package hack.jynxified.jheap_anonymizer.app;

import java.io.IOException;
import java.lang.module.ModuleFinder;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import hack.jynxified.jheap_anonymizer.cli.Logger;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;
import hack.jynxified.jheap_anonymizer.ioc.ObjectRegistrar;

/**
 * <p>The central component for anonymizing heap dumps.</p>
 * 
 * <p>All segments of a dump are either written unchanged to the target file or anonymized beforehand.</p>
 * 
 * <p>Anonymization is generally performed by replacing all relevant bytes with the character '{@code X}'. The only
 * exception is values in UTF-8 segments. Since some of these represent critical identifiers, they are replaced by an
 * HMAC-SHA256 of their value, except for JDK class names and the structure of array class names, which analyzers rely on.
 * The HMAC key is a secret random value generated per processor (and therefore per heap dump file) and never written
 * anywhere, so anonymized names cannot be recovered by hashing guessed names (dictionary attack).</p>
 * 
 * <p><strong>Important note:</strong> This class is NOT thread-safe.</p>
 */
public class AnonymizerRecordProcessor {

	private static final HexFormat HEX_FORMAT = HexFormat.of();

	/** Algorithm used to anonymize names; keyed, so that hashes of guessed names cannot be compared. */
	private static final String NAME_HASH_ALGORITHM = "HmacSHA256";

	/** Length of the secret random key for {@link #NAME_HASH_ALGORITHM} in bytes (equals the SHA-256 output size). */
	static final int NAME_HASH_KEY_LENGTH = 32;

	/** Cryptographically strong source for the secret per-file name hash keys. */
	private static final SecureRandom SECURE_RANDOM = new SecureRandom();

	/**
	 * All packages of the JDK in internal form (e.g. {@code java/lang}), determined from the modules of the Java runtime
	 * this tool runs on. Classes from these packages are not anonymized, see {@link #anonymizeClassName(byte[])}.
	 * Third-party packages that merely share a prefix with JDK packages (e.g. {@code javax/servlet}) are not included.
	 */
	static final Set<String> JDK_PACKAGES = ModuleFinder.ofSystem().findAll().stream()
			.flatMap(module -> module.descriptor().packages().stream())
			.map(packageName -> packageName.replace('.', '/'))
			.collect(Collectors.toUnmodifiableSet());

	/** Type signature characters of primitive array element types, as used in array class names like {@code [I}. */
	private static final String PRIMITIVE_TYPE_SIGNATURES = "ZCFDBSIJ";

	/**
	 * The role a UTF-8 string ID plays elsewhere in the dump, as determined by
	 * {@link #prescanDumpRecord(HprofRecord)}. Used to tag an otherwise completely
	 * opaque SHA-256 hash with a fixed, recognizable prefix so that anonymized names can still be
	 * identified as a class name, method name, or variable (field) name.
	 */
	enum IdentifierKind {

		CLASS_NAME("class_"),
		METHOD_NAME("method_"),
		VARIABLE_NAME("variable_"),
		UNKNOWN("");

		private final String prefix;

		IdentifierKind(final String prefix) {
			this.prefix = prefix;
		}

		String getPrefix() {
			return prefix;
		}
	}

	private final Logger logger;
	private final HprofInputStream inStream;
	private final HprofOutputStream outStream;
	private final AnonymizationLevel level;

	private final byte[] anonymizedDataBuffer;
	final Map<Long, IdentifierKind> identifierKinds;
	private final Map<Long, ClassMetaInfo> classInfoMap;
	/** Keyed hash for names; only initialized at {@link AnonymizationLevel#MAXIMUM}, otherwise {@code null}. */
	private final Mac nameHasher;

	private long totalBytesAnonymized = 0;
	
	/**
	 * Creates a new instance of the class with a new secret random key for anonymizing names. Since one instance
	 * processes exactly one heap dump file, every file gets its own key, so equal names in different files are
	 * anonymized differently.
	 *
	 * @param inStream  An HPROF input stream used to read the original heap dump file.
	 * @param outStream An HPROF output stream used to write the anonymized data to a new HPROF file.
	 * @throws IOException If the processor fails to initialize.
	 */
	public AnonymizerRecordProcessor(final HprofInputStream inStream, final HprofOutputStream outStream) throws IOException {
		this(inStream, outStream, generateNameHashKey());
	}

	/**
	 * Creates a new instance of the class with the given secret key for anonymizing names. Intended for tests that need
	 * reproducible anonymized names.
	 *
	 * @param inStream     An HPROF input stream used to read the original heap dump file.
	 * @param outStream    An HPROF output stream used to write the anonymized data to a new HPROF file.
	 * @param nameHashKey  The secret key for anonymizing names; at least {@link #NAME_HASH_KEY_LENGTH} bytes. The array
	 *                     is copied, so the caller may wipe it afterwards.
	 * @throws IOException If the processor fails to initialize.
	 * @throws NullPointerException If {@code nameHashKey} is {@code null}.
	 * @throws IllegalArgumentException If {@code nameHashKey} is shorter than {@link #NAME_HASH_KEY_LENGTH} bytes.
	 */
	AnonymizerRecordProcessor(final HprofInputStream inStream, final HprofOutputStream outStream,
			final byte[] nameHashKey) throws IOException {

		Objects.requireNonNull(nameHashKey, "nameHashKey is null");
		if (nameHashKey.length < NAME_HASH_KEY_LENGTH) {
			throw new IllegalArgumentException(String.format(
					"nameHashKey must have at least %d bytes, but has %d", NAME_HASH_KEY_LENGTH, nameHashKey.length));
		}

		this.logger = ObjectRegistrar.get(Logger.class);
		this.inStream = inStream;
		this.outStream = outStream;
		this.level = ObjectRegistrar.get(ParamsMixin.class).getAnonymizationLevel();
		
		anonymizedDataBuffer = new byte[1024000];
		Arrays.fill(anonymizedDataBuffer, (byte) 'X');

		identifierKinds = new HashMap<>(1000);
		classInfoMap = new HashMap<>(1000);
		
		nameHasher = level.isAtLeast(AnonymizationLevel.MAXIMUM) ? createNameHasher(nameHashKey) : null;
	}

	/**
	 * Generates a new secret random key for anonymizing names.
	 *
	 * @return A new key of {@link #NAME_HASH_KEY_LENGTH} random bytes.
	 */
	private static byte[] generateNameHashKey() {
		final byte[] key = new byte[NAME_HASH_KEY_LENGTH];
		SECURE_RANDOM.nextBytes(key);
		return key;
	}

	/**
	 * Creates the keyed hash used to anonymize names.
	 *
	 * @param nameHashKey The secret key; at least {@link #NAME_HASH_KEY_LENGTH} bytes.
	 * @return A {@link Mac} initialized with the given key.
	 * @throws IOException If the algorithm is not available or the key is rejected.
	 */
	private static Mac createNameHasher(final byte[] nameHashKey) throws IOException {
		try {
			final Mac mac = Mac.getInstance(NAME_HASH_ALGORITHM);
			mac.init(new SecretKeySpec(nameHashKey, NAME_HASH_ALGORITHM));
			return mac;
		} catch (final NoSuchAlgorithmException | InvalidKeyException e) {
			throw new IOException("Failed to initialize the " + NAME_HASH_ALGORITHM + " name hasher", e);
		}
	}
	
	/**
	 * Processes a single HPROF record, i.e. a subsegment of the dump.
	 *
	 * @param record The record to process.
	 * @throws IOException If an error occurs while processing the record.
	 */
	public void processDumpRecord(final HprofRecord record) throws IOException {
		
		logger.trace("%s [name: %s, tag: 0x%s, size: %d byte(s), pos: %d]", 
				(record.isSubRecord() ? "  |-- SUB-RECORD" : "RECORD"), record.getRecordType().name(), 
				record.getRecordType().getTag(), record.getBodySize(), record.getStartPos());
		
		if (record.isType(TopLevelRecordType.HPROF_UTF8) && level.isAtLeast(AnonymizationLevel.MAXIMUM)) {
			processUtf8Names(record);
		} else {
		
			outStream.writeRecord(record);
			
			if(record.isType(TopLevelRecordType.HPROF_HEAP_DUMP, TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT)) {
				return;
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN)) {
				processGcRootUnknown();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL)) {
				processGcRootJniGlobal();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_JNI_LOCAL)) {
				processGcRootJniLocal();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_JAVA_FRAME)) {
				processGcRootJavaFrame();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_NATIVE_STACK)) {
				processGcRootNativeStack();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_STICKY_CLASS)) {
				processGcRootStickyClass();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_THREAD_BLOCK)) {
				processGcRootThreadBlock();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_MONITOR_USED)) {
				processGcRootMonitorUsed();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_ROOT_THREAD_OBJ)) {
				processGcRootThreadObject();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_CLASS_DUMP)) {
				processClassDump();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_INSTANCE_DUMP)) {
				processInstanceDump();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_OBJ_ARRAY_DUMP)) {
				processObjectArrayDump();
			} else if(record.isType(SubLevelRecordType.HPROF_GC_PRIM_ARRAY_DUMP)) {
				processPrimitiveArrayDump();
			} else {
				outStream.write(inStream.read(record.getBodySize()));
			}
		}
	}
    
	/**
	 * Returns the total number of anonymized bytes in the heap dump.
	 *
	 * @return The total number of anonymized bytes in the heap dump.
	 */
	public long getTotalBytesAnonymized() {
		return totalBytesAnonymized;
	}
	
	/**
	 * Processes the dump of UTF-8 encoded internal names and values, such as class paths.
	 *
	 * <p>Every value is replaced by the SHA-256 checksum of its original content. This preserves comparability
	 * (identical values result in identical checksums) without allowing the original value to be inferred.</p>
	 *
	 * <p>If {@link #prescanDumpRecord(HprofRecord)} has determined that this name ID is used elsewhere in the
	 * dump as a class name, method name, or variable (field) name, the checksum is tagged with a fixed, matching prefix
	 * ({@code class_}, {@code method_}, {@code variable_}). This keeps the anonymized value recognizable as what it
	 * originally represented, even though its actual content can no longer be inferred.</p>
	 *
	 * <p>Class names are subject to the exceptions described in {@link #anonymizeClassName(byte[])}: JDK classes and the
	 * structure of array class names are preserved, because heap dump analyzers such as Memory Analyzer (MAT) rely on
	 * them to build their object model. Without these exceptions, MAT replaces classes like {@code java.lang.Class} and
	 * all primitive array classes with synthetic substitutes, which changes shallow sizes, retained sizes and the
	 * dominator tree.</p>
	 *
	 * @param record The metadata of the UTF-8 dump segment.
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processUtf8Names(final HprofRecord record) throws IOException {

		final int contentSize = record.getBodySize() - inStream.getIdentifierSize();

		final long nameId = inStream.readIdentifier(); // name ID
		final byte[] buffer = inStream.read(contentSize); // UTF8 characters (no trailing zero)

		final IdentifierKind kind = identifierKinds.getOrDefault(nameId, IdentifierKind.UNKNOWN);

		final byte[] digestedBuffer = (kind == IdentifierKind.CLASS_NAME)
				? anonymizeClassName(buffer)
				: prefixedChecksum(kind, buffer);
		final int digestedContentSize = inStream.getIdentifierSize() + digestedBuffer.length;

		final HprofRecord newRecord = new HprofRecord(record.getRecordType(), digestedContentSize, record.getStartPos());

		outStream.writeRecord(newRecord);
		outStream.writeIdentifier(nameId);
		outStream.write(digestedBuffer);
	}

	/**
	 * Anonymizes a class name in internal form (e.g. {@code com/example/Foo}, {@code [I}, {@code [[Lcom/example/Foo;}).
	 *
	 * <ul>
	 * <li>Classes from a package of the JDK (see {@link #JDK_PACKAGES}) are kept unchanged. They do not reveal
	 * anything about the application, and analyzers rely on some of them, e.g. {@code java/lang/Object},
	 * {@code java/lang/Class} and {@code java/lang/ClassLoader}.</li>
	 * <li>Primitive array classes (e.g. {@code [I}, {@code [[B}) are kept unchanged.</li>
	 * <li>For object array classes, only the element class name is anonymized, while the array structure
	 * ({@code [...L...;}) is kept. The element class name is anonymized exactly like the class name itself, so that
	 * the array is still recognized as an array of that (anonymized) class.</li>
	 * <li>All other class names are replaced by {@code class_} plus the SHA-256 checksum.</li>
	 * </ul>
	 *
	 * @param className The class name in internal form, as stored in the UTF-8 record.
	 * @return The anonymized class name, UTF-8 encoded.
	 */
	protected byte[] anonymizeClassName(final byte[] className) {

		int dimensions = 0;
		while (dimensions < className.length && className[dimensions] == '[') {
			dimensions++;
		}

		if (dimensions == 0) {
			return isJdkClass(className) ? className : prefixedChecksum(IdentifierKind.CLASS_NAME, className);
		}

		final int elementLength = className.length - dimensions;

		// Primitive array, e.g. "[I" or "[[B".
		if (elementLength == 1 && PRIMITIVE_TYPE_SIGNATURES.indexOf(className[dimensions]) >= 0) {
			return className;
		}

		// Object array, e.g. "[Lcom/example/Foo;" -> "[Lclass_<checksum>;".
		if (elementLength > 2 && className[dimensions] == 'L' && className[className.length - 1] == ';') {

			final byte[] elementClassName = Arrays.copyOfRange(className, dimensions + 1, className.length - 1);
			final byte[] anonymizedElementClassName = isJdkClass(elementClassName)
					? elementClassName
					: prefixedChecksum(IdentifierKind.CLASS_NAME, elementClassName);

			final byte[] result = new byte[dimensions + 1 + anonymizedElementClassName.length + 1];
			Arrays.fill(result, 0, dimensions, (byte) '[');
			result[dimensions] = 'L';
			System.arraycopy(anonymizedElementClassName, 0, result, dimensions + 1, anonymizedElementClassName.length);
			result[result.length - 1] = ';';
			return result;
		}

		// Malformed array class name: anonymize it as a whole.
		return prefixedChecksum(IdentifierKind.CLASS_NAME, className);
	}

	/**
	 * Checks whether the given class name in internal form belongs to a package of the JDK.
	 *
	 * @param className The class name in internal form, e.g. {@code java/util/HashMap$Node}.
	 * @return {@code true} if the class belongs to a JDK package; {@code false} otherwise, including for classes in the
	 *         unnamed package.
	 */
	private static boolean isJdkClass(final byte[] className) {
		final String name = new String(className, StandardCharsets.UTF_8);
		final int lastSlash = name.lastIndexOf('/');
		return lastSlash > 0 && JDK_PACKAGES.contains(name.substring(0, lastSlash));
	}

	/**
	 * Returns the prefix of the given identifier kind followed by the hex-encoded HMAC-SHA256 of the given value, keyed
	 * with this processor's secret key.
	 *
	 * @param kind The kind of identifier, which determines the prefix.
	 * @param value The value to compute the keyed hash of.
	 * @return The prefixed keyed hash, UTF-8 encoded.
	 */
	private byte[] prefixedChecksum(final IdentifierKind kind, final byte[] value) {
		final String hash = HEX_FORMAT.formatHex(nameHasher.doFinal(value));
		return (kind.getPrefix() + hash).getBytes(StandardCharsets.UTF_8);
	}

	/**
	 * <p>Pre-scans a single HPROF record, purely to determine how each UTF-8 string ID is used elsewhere in the dump:
	 * as a class name (via {@code HPROF_LOAD_CLASS}), as a method name (via {@code HPROF_FRAME}), or as a variable/field
	 * name (via the static and instance field entries of {@code HPROF_GC_CLASS_DUMP}). Nothing is written to the output
	 * stream; the record body is only read from the input stream or skipped over.</p>
	 *
	 * <p>This scan is required because the UTF-8 string table always precedes the records that reference it, so this
	 * classification cannot be derived during the single, regular forward pass used by {@link #processDumpRecord(HprofRecord)}.
	 * The caller must therefore pass every record of the dump to this method first, then reset the input stream via
	 * {@link HprofInputStream#clear()}, and only then start the regular pass on the same stream.</p>
	 *
	 * @param record The record to pre-scan, as just returned by {@link HprofInputStream#nextRecord()}.
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	public void prescanDumpRecord(final HprofRecord record) throws IOException {

		if (record.isType(TopLevelRecordType.HPROF_LOAD_CLASS)) {
			prescanLoadClass();
		} else if (record.isType(TopLevelRecordType.HPROF_FRAME)) {
			prescanFrame();
		} else if (record.isType(SubLevelRecordType.HPROF_GC_CLASS_DUMP)) {
			prescanClassDump();
		} else if (record.isType(SubLevelRecordType.HPROF_GC_INSTANCE_DUMP)) {
			prescanInstanceDump();
		} else if (record.isType(SubLevelRecordType.HPROF_GC_OBJ_ARRAY_DUMP)) {
			prescanObjectArrayDump();
		} else if (record.isType(SubLevelRecordType.HPROF_GC_PRIM_ARRAY_DUMP)) {
			prescanPrimitiveArrayDump();
		} else if (record.isSubRecord()) {
			prescanSimpleGcRoot(record.getRecordType());
		} else if (!record.isType(TopLevelRecordType.HPROF_HEAP_DUMP, TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT)) {
			inStream.skip(record.getBodySize());
		}
	}

	/**
	 * Records how a UTF-8 string ID is used. The JVM stores identical strings only once, so the same ID can be used for
	 * several kinds (e.g. a class {@code Foo} in the unnamed package and a field named {@code Foo}). In that case,
	 * {@link IdentifierKind#CLASS_NAME} takes precedence, because class names must be anonymized consistently with the
	 * element class names of array classes (see {@link #anonymizeClassName(byte[])}); otherwise, the last usage wins.
	 *
	 * @param nameId The UTF-8 string ID.
	 * @param kind The kind of usage found.
	 */
	private void classifyIdentifier(final long nameId, final IdentifierKind kind) {
		if (kind == IdentifierKind.CLASS_NAME || identifierKinds.get(nameId) != IdentifierKind.CLASS_NAME) {
			identifierKinds.put(nameId, kind);
		}
	}

	/**
	 * Reads a {@code HPROF_LOAD_CLASS} record far enough to classify its class name string ID as {@link IdentifierKind#CLASS_NAME}.
	 *
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	private void prescanLoadClass() throws IOException {

		inStream.skipInt();        // Class serial number
		inStream.skipIdentifier(); // Class object ID
		inStream.skipInt();        // Stack trace serial number

		final long classNameId = inStream.readIdentifier(); // Class name string ID
		classifyIdentifier(classNameId, IdentifierKind.CLASS_NAME);
	}

	/**
	 * Reads a {@code HPROF_FRAME} record far enough to classify its method name string ID as {@link IdentifierKind#METHOD_NAME}.
	 *
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	private void prescanFrame() throws IOException {

		inStream.skipIdentifier(); // Stack frame ID

		final long methodNameId = inStream.readIdentifier(); // Method name string ID
		classifyIdentifier(methodNameId, IdentifierKind.METHOD_NAME);

		inStream.skipIdentifier(); // Method signature string ID
		inStream.skipIdentifier(); // Source file name string ID
		inStream.skipInt();        // Class serial number
		inStream.skipInt();        // Line number
	}

	/**
	 * Reads a {@code HPROF_GC_CLASS_DUMP} sub-record far enough to classify the name string ID of every static and
	 * instance field as {@link IdentifierKind#VARIABLE_NAME}. All constant pool and static field values are skipped,
	 * since only the field names—not their values—are relevant for this classification.
	 *
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	private void prescanClassDump() throws IOException {

		inStream.skipIdentifier(); // Class object ID
		inStream.skipInt();        // Stack trace serial number
		inStream.skipIdentifier(); // Super class object ID
		inStream.skipIdentifier(); // Class loader object ID
		inStream.skipIdentifier(); // Signers object ID
		inStream.skipIdentifier(); // Protection domain object ID
		inStream.skipIdentifier(); // Reserved #1
		inStream.skipIdentifier(); // Reserved #2
		inStream.skipInt();        // Instance size in bytes

		final short constantPoolSize = inStream.readShort();
		for (int i = 0; i < Short.toUnsignedInt(constantPoolSize); i++) {
			inStream.skipShort();                             // Constant pool index
			inStream.skip(getDataTypeSize(inStream.readByte())); // Constant value
		}

		final short numberOfStaticFields = inStream.readShort();
		for (int i = 0; i < Short.toUnsignedInt(numberOfStaticFields); i++) {

			final long staticFieldNameId = inStream.readIdentifier(); // Static field name string ID
			classifyIdentifier(staticFieldNameId, IdentifierKind.VARIABLE_NAME);

			inStream.skip(getDataTypeSize(inStream.readByte())); // Static field value
		}

		final short numberOfInstanceFields = inStream.readShort();
		for (int i = 0; i < Short.toUnsignedInt(numberOfInstanceFields); i++) {

			final long instanceFieldNameId = inStream.readIdentifier(); // Instance field name string ID
			classifyIdentifier(instanceFieldNameId, IdentifierKind.VARIABLE_NAME);

			inStream.skipByte(); // Instance field data type (no value follows here, only metadata)
		}
	}

	/**
	 * Skips over a {@code HPROF_GC_INSTANCE_DUMP} sub-record. Unlike {@link #processInstanceDump()}, the per-field
	 * layout does not need to be resolved here, since the record already states the total number of value bytes
	 * that follow.
	 *
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	private void prescanInstanceDump() throws IOException {

		inStream.skipIdentifier(); // Object ID
		inStream.skipInt();        // Stack trace serial number
		inStream.skipIdentifier(); // Class object ID

		final int bytesThatFollow = inStream.readInt(); // Number of bytes that follow
		inStream.skip(bytesThatFollow);
	}

	/**
	 * Skips over a {@code HPROF_GC_OBJ_ARRAY_DUMP} sub-record.
	 *
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	private void prescanObjectArrayDump() throws IOException {

		inStream.skipIdentifier(); // Object array ID
		inStream.skipInt();        // Stack trace serial number

		final int numberOfElements = inStream.readInt(); // Number of elements in array
		inStream.skipIdentifier(); // Array class object ID

		inStream.skip((long) numberOfElements * inStream.getIdentifierSize());
	}

	/**
	 * Skips over a {@code HPROF_GC_PRIM_ARRAY_DUMP} sub-record.
	 *
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	private void prescanPrimitiveArrayDump() throws IOException {

		inStream.skipIdentifier(); // Array object ID
		inStream.skipInt();        // Stack trace serial number

		final int numberOfElements = inStream.readInt(); // Number of array elements
		final byte elementType = inStream.readByte();     // Array value data type

		inStream.skip((long) numberOfElements * getDataTypeSize(elementType));
	}

	/**
	 * Skips over any of the simple GC root sub-records ({@code HPROF_GC_ROOT_UNKNOWN}, {@code HPROF_GC_ROOT_JNI_GLOBAL},
	 * {@code HPROF_GC_ROOT_JNI_LOCAL}, {@code HPROF_GC_ROOT_JAVA_FRAME}, {@code HPROF_GC_ROOT_NATIVE_STACK},
	 * {@code HPROF_GC_ROOT_STICKY_CLASS}, {@code HPROF_GC_ROOT_THREAD_BLOCK}, {@code HPROF_GC_ROOT_MONITOR_USED}, or
	 * {@code HPROF_GC_ROOT_THREAD_OBJ}), none of which reference any UTF-8 string ID.
	 *
	 * @param recordType The concrete type of the GC root sub-record, used to determine its exact layout.
	 * @throws IOException If an error occurs while reading from the input stream.
	 */
	private void prescanSimpleGcRoot(final RecordType recordType) throws IOException {

		if (recordType == SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL) {
			inStream.skipIdentifier();
			inStream.skipIdentifier();
		} else if (recordType == SubLevelRecordType.HPROF_GC_ROOT_JNI_LOCAL
				|| recordType == SubLevelRecordType.HPROF_GC_ROOT_JAVA_FRAME
				|| recordType == SubLevelRecordType.HPROF_GC_ROOT_THREAD_OBJ) {
			inStream.skipIdentifier();
			inStream.skipInt();
			inStream.skipInt();
		} else if (recordType == SubLevelRecordType.HPROF_GC_ROOT_NATIVE_STACK
				|| recordType == SubLevelRecordType.HPROF_GC_ROOT_THREAD_BLOCK) {
			inStream.skipIdentifier();
			inStream.skipInt();
		} else {
			// HPROF_GC_ROOT_UNKNOWN, HPROF_GC_ROOT_STICKY_CLASS, HPROF_GC_ROOT_MONITOR_USED
			inStream.skipIdentifier();
		}
	}

	/**
	 * Processes an unknown GC root record by copying its object identifier.
	 * <p>
	 * Reads the object ID from the input stream and writes it unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootUnknown() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
	}
	
	/**
	 * Processes a GC root thread object record by copying its object identifier, thread serial number, and stack trace serial number.
	 * <p>
	 * Reads the thread root metadata from the input stream and writes it unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootThreadObject() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Thread Object ID
		outStream.writeInt(inStream.readInt()); // Thread serial number
		outStream.writeInt(inStream.readInt()); // Stack Trace serial number
	}
	
	/**
	 * Processes a JNI global reference GC root record by copying its object identifier and global reference identifier.
	 * <p>
	 * Reads the object ID and the JNI global reference ID from the input stream and writes them unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootJniGlobal() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
		outStream.writeIdentifier(inStream.readIdentifier()); // JNI global ref ID
	}
	
	/**
	 * Processes a JNI local reference GC root record by copying its object identifier, thread serial number, and frame number.
	 * <p>
	 * Reads the JNI local reference metadata from the input stream and writes it unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootJniLocal() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
		outStream.writeInt(inStream.readInt()); // Thread serial number
		outStream.writeInt(inStream.readInt()); // Frame number in Stack Trace (-1 when empty)
	}
	
	/**
	 * Processes a Java local variable GC root record by copying its object identifier, thread serial number, and stack frame index.
	 * <p>
	 * Reads the Java frame reference metadata from the input stream and writes it unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootJavaFrame() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
		outStream.writeInt(inStream.readInt()); // Thread serial number
		outStream.writeInt(inStream.readInt()); // Frame number in Stack Trace (-1 when empty)
	}
	
	/**
	 * Processes a native stack GC root record by copying its object identifier and thread serial number.
	 * <p>
	 * Reads the native stack reference metadata from the input stream and writes it unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootNativeStack() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
		outStream.writeInt(inStream.readInt()); // Thread serial number
	}
	
	/**
	 * Processes a sticky class GC root record by copying its object identifier.
	 * <p>
	 * Reads the system class object ID from the input stream and writes it unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootStickyClass() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
	}
	
	/**
	 * Processes a thread block GC root record by copying its object identifier and thread serial number.
	 * <p>
	 * Reads the thread block reference metadata from the input stream and writes it unchanged to the output stream.
	 * </p>

	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootThreadBlock() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
		outStream.writeInt(inStream.readInt()); // Thread serial number
	}
	
	/**
	 * Processes a monitor-used GC root record by copying its object identifier.
	 * <p>
	 * Reads the object ID of the synchronized monitor from the input stream and writes it unchanged to the output stream.
	 * </p>
	 *
	 * @throws IOException If an error occurs while reading from the input stream or writing to the output stream.
	 */
	protected void processGcRootMonitorUsed() throws IOException {
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
	}
	
	/**
	 * Processes the class dump record. This segment contains the following data relevant for processing:
	 * <ul>
	 *   <li>The unique ID of the class within the dump.</li>
	 *   <li>The unique ID of the immediate superclass within the dump (if the class inherits from another class).</li>
	 *   <li>All constants from the class's constant pool along with their values.</li>
	 *   <li>All static fields of the class along with their values.</li>
	 *   <li>All instance variables of the class along with their data types (but without values).</li>
	 * </ul>
	 * The information regarding instance variables is collected and used later for anonymizing the
	 * {@code HPROF_GC_INSTANCE_DUMP} section.
	 *
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processClassDump() throws IOException {

		final long classObjectId = inStream.readIdentifier(); // Class Object ID
		outStream.writeIdentifier(classObjectId); 
		
		outStream.writeInt(inStream.readInt()); // Stack Trace serial number
		
		final long superClassObjectId = inStream.readIdentifier(); // Super class Object ID
		outStream.writeIdentifier(superClassObjectId);
		
		outStream.writeIdentifier(inStream.readIdentifier()); // Class Loader Object ID
		outStream.writeIdentifier(inStream.readIdentifier()); // Signers Object ID
		outStream.writeIdentifier(inStream.readIdentifier()); // Protection Domain Object ID
		outStream.writeIdentifier(inStream.readIdentifier()); // Reserved #1
		outStream.writeIdentifier(inStream.readIdentifier()); // Reserved #2
		
		// Instance size in bytes
		final int instanceSize = inStream.readInt();
		outStream.writeInt(instanceSize);
		
		logger.trace("     > Class ID: %s, Super Class ID: %s, Instance size: %d byte(s)",
				classObjectId, superClassObjectId, instanceSize);

		processClassDumpConstantPool();
		processClassDumpStaticFields();
		processClassDumpInstanceVariables(classObjectId, superClassObjectId);
    }
	
	/**
	 * Processes the dump of a class's constant fields ({@code final}) along with their values.
	 * 
	 * <p>These values are anonymized starting at {@link AnonymizationLevel#EXTENDED}, provided they are not object references;
	 * otherwise, they are copied unchanged. This is the most crucial part to avoid skewing analysis results in tools like
	 * Memory Analyzer (MAT).</p>
	 *
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processClassDumpConstantPool() throws IOException {
		
		final short constantPoolSizeRaw = inStream.readShort(); // Number of constant values
		final int constantPoolSize = Short.toUnsignedInt(constantPoolSizeRaw);
		outStream.writeShort(constantPoolSizeRaw);

		int constantPoolTotalBytes = 0;
		int constantPoolAnonymizedBytes = 0;
		for(int i=0; i < constantPoolSize; i++) {
			
			outStream.writeShort(inStream.readShort()); // Constant pool index of value
			
			final byte entryType = inStream.readByte(); // Constant value data type
			outStream.writeByte(entryType);
			
			final int dataTypeSize = getDataTypeSize(entryType);
			
			constantPoolTotalBytes += dataTypeSize;

			if(level.isAtLeast(AnonymizationLevel.EXTENDED) && !DataType.isReference(entryType)) {
				inStream.skip(dataTypeSize);
				writeAnonymizedData(dataTypeSize);
				constantPoolAnonymizedBytes += dataTypeSize;
			} else {
				outStream.write(inStream.read(dataTypeSize)); // Constant value
			}
		}

		logger.debug("     > [ANONYMIZED] %d constant pool value(s), %d of %d byte(s)", constantPoolSize,
				constantPoolAnonymizedBytes, constantPoolTotalBytes);
	}
	
	/**
	 * Processes the dump of a class's static fields ({@code static}) along with their values.
	 * 
	 * <p>These values are anonymized starting at {@link AnonymizationLevel#EXTENDED}, provided they are not object references;
	 * otherwise, they are copied unchanged. This is the most crucial part to avoid skewing analysis results in tools like
	 * Memory Analyzer (MAT).</p>
	 *
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processClassDumpStaticFields() throws IOException {
		
		final short numberOfStaticFieldsRaw = inStream.readShort(); // Number of static fields
		final int numberOfStaticFields = Short.toUnsignedInt(numberOfStaticFieldsRaw);
		outStream.writeShort(numberOfStaticFieldsRaw);
		
		final byte[] staticFieldTypes = new byte[numberOfStaticFields];
		int staticFieldsTotalBytes = 0;
		int staticFieldsAnonymizedBytes = 0;
		for(int i=0; i < numberOfStaticFields; i++) {
			
			outStream.writeIdentifier(inStream.readIdentifier()); // Static field name string ID
			
			final byte entryType = inStream.readByte(); // Static value data type
			outStream.writeByte(entryType);
			
			staticFieldTypes[i] = entryType;
			
			final int dataTypeSize = getDataTypeSize(entryType);
			
			staticFieldsTotalBytes += dataTypeSize;
			
			if(level.isAtLeast(AnonymizationLevel.EXTENDED) && !DataType.isReference(entryType)) {
				inStream.skip(dataTypeSize);
				writeAnonymizedData(dataTypeSize);
				staticFieldsAnonymizedBytes += dataTypeSize;
			} else {
				outStream.write(inStream.read(dataTypeSize));
			}
		}

		logger.debug("     > [ANONYMIZED] %d static field value(s), %d of %d byte(s)", numberOfStaticFields,
				staticFieldsAnonymizedBytes, staticFieldsTotalBytes);
	}
	
	/**
	 * Processes the dump of a class's instance variables. This section does not yet contain live data, but merely
	 * metadata about the variables, such as their names and data types. This information is relevant later for the
	 * {@code HPROF_GC_INSTANCE_DUMP} section, as it contains the values of each individual instance variable as a byte
	 * array without explicit delimiters. In order to selectively anonymize only relevant variables (e.g., strings and
	 * numeric values, but not object references), this step tracks which instance variables each class possesses, their
	 * data types, and their layout order.
	 *
	 * @param classObjectId The ID of the class as defined in the {@code HPROF_GC_CLASS_DUMP} segment.
	 * @param superClassObjectId The ID of the immediate superclass of this class as defined in the
	 *                           {@code HPROF_GC_CLASS_DUMP} segment, or {@code 0} if the class has no superclass.
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processClassDumpInstanceVariables(final long classObjectId, final long superClassObjectId)
			throws IOException {
		
		final short numberOfInstanceFieldsRaw = inStream.readShort(); // Number of instance fields
		final int numberOfInstanceFields = Short.toUnsignedInt(numberOfInstanceFieldsRaw);
		outStream.writeShort(numberOfInstanceFieldsRaw);

		final byte[] instanceFieldTypes = new byte[numberOfInstanceFields];
		for(int i=0; i < numberOfInstanceFields; i++) {
			
			outStream.writeIdentifier(inStream.readIdentifier()); // Instance field name string ID
			
			final byte instanceFieldType = inStream.readByte();
			outStream.writeByte(instanceFieldType); // Instance field data type
			
			instanceFieldTypes[i] = instanceFieldType;
		}
		
		classInfoMap.computeIfAbsent(classObjectId, e -> new ClassMetaInfo(classObjectId, superClassObjectId, instanceFieldTypes));
		
		logger.trace("     > %d instance field(s) [ %s]", numberOfInstanceFields,
				toDataTypeSizesString(instanceFieldTypes));
	}
	
	/**
	 * Processes an object instance dump. This segment contains the live data for all associated instance variables
	 * of the class. The values are stored sequentially in a byte array without explicit delimiters; therefore, the
	 * metadata from the instance variable section of the {@code HPROF_GC_CLASS_DUMP} segment is required here.
	 * Unless they represent object references, all live data values are anonymized.
	 *
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processInstanceDump() throws IOException {
    	
		outStream.writeIdentifier(inStream.readIdentifier()); // Object ID
		outStream.writeInt(inStream.readInt()); // Stack Trace serial number
		
		final long classObjectId = inStream.readIdentifier(); // Class Object ID
		outStream.writeIdentifier(classObjectId); 
		
		final int bytesThatFollow = inStream.readInt(); // Number of bytes that follow
		outStream.writeInt(bytesThatFollow);

		final byte[] instanceFieldTypes = determineInstanceFieldTypes(classObjectId);
		
		int bytesProcessed = 0;
		int bytesAnonymized = 0;
		int instanceFieldsAnonymized = 0;

		for(int i=0; i < instanceFieldTypes.length; i++) {
			
			final byte valueDataType = instanceFieldTypes[i];
			final int dataTypeSize = getDataTypeSize(valueDataType);
			final boolean isReference = DataType.isReference(valueDataType);

			if(!isReference) {
				inStream.skip(dataTypeSize);
				writeAnonymizedData(dataTypeSize);
			} else {
				outStream.write(inStream.read(dataTypeSize));
			}
			
			bytesProcessed += dataTypeSize;
			bytesAnonymized += (!isReference ? dataTypeSize : 0);
			instanceFieldsAnonymized += (!isReference ? 1 : 0);
		}
		
		if ( bytesProcessed != bytesThatFollow ) {
			throw new IOException(
				String.format("Failed to process instance dump segment of class ID %d, expected %d byte(s) of instance field values but found %d", 
						classObjectId, bytesThatFollow, bytesProcessed));
		}
		
		logger.debug("     > [ANONYMIZED] %d of %d instance field(s) (%d of %d byte(s)) of class ID %d [ %s]",
				instanceFieldsAnonymized, instanceFieldTypes.length, bytesAnonymized, bytesThatFollow, classObjectId,
				toByteValueString(instanceFieldTypes));
    }
	
	/**
	 * Processes the dump of an array consisting solely of object references. Such an array does not need to be
	 * anonymized because object references do not disclose actual real-world data and are essential for correct
	 * analysis in a heap dump analyzer tool like MAT.
	 *
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processObjectArrayDump() throws IOException {
    	
		outStream.writeIdentifier(inStream.readIdentifier()); // Object Array ID
		outStream.writeInt(inStream.readInt()); // Stack Trace serial number
		
		final int numberOfElements = inStream.readInt(); // Number of elements in array
		outStream.writeInt(numberOfElements);

		logger.trace("     > %d object array element(s)", numberOfElements);

		outStream.writeIdentifier(inStream.readIdentifier()); // Array class object ID
		
		for(int i=0; i < numberOfElements; i++) {
			outStream.writeIdentifier(inStream.readIdentifier()); // Array element
		}
    }
	
	/**
	 * Processes the dump of an array consisting of primitive data types (i.e., {@code int}, {@code char},
	 * {@code long}, etc.). These values represent live data and are therefore always fully anonymized.
	 *
	 * @throws IOException If an error occurs while reading or writing the dump data.
	 */
	protected void processPrimitiveArrayDump() throws IOException {

		outStream.writeIdentifier(inStream.readIdentifier()); // Array Object ID
    	outStream.writeInt(inStream.readInt()); // Stack Trace serial number

    	final int numberOfElements = inStream.readInt(); // Number of array elements
    	final byte elementType = inStream.readByte(); // Array value data type
    	
    	outStream.writeInt(numberOfElements);
    	outStream.writeByte(elementType);

    	final int elementDataSize = getDataTypeSize(elementType);
    	final long arrayValueBytesInTotal = (long) numberOfElements * elementDataSize;

    	inStream.skip(arrayValueBytesInTotal);
    	
    	writeAnonymizedData(arrayValueBytesInTotal);
    	
    	logger.debug("     > [ANONYMIZED] %d primitive array element(s) of type %s (%d byte(s) each, %d byte(s) in total)",
    			numberOfElements, elementType, elementDataSize, arrayValueBytesInTotal);

    	totalBytesAnonymized += arrayValueBytesInTotal;
    }

	/**
	 * Returns the size of the given data type in bytes.
	 *
	 * @param type The data type whose size is to be determined.
	 * @return The size of the given data type in bytes.
	 * @throws IOException If an unknown data type is provided that cannot be resolved.
	 */
	protected int getDataTypeSize(final byte type) throws IOException {
		
		final DataType dataType = DataType.getTypeFor(type);

        return switch (dataType) {
            case OBJECT, ARRAY -> inStream.getIdentifierSize();
            case BOOLEAN, BYTE -> 1;
            case CHAR, SHORT -> 2;
            case FLOAT, INTEGER -> 4;
            case DOUBLE, LONG -> 8;
            default -> throw new IOException("Unknown data type '" + type + "' found");
        };
	}
	
	/**
	 * <p>Generates an array containing the data types of all instance fields for a Java class and all its superclasses,
	 * based on the metadata found in the heap dump across its entire class hierarchy. This information is required to
	 * ensure that only instance values that do not represent object references are anonymized in the
	 * {@code HPROF_GC_INSTANCE_DUMP} segment. Indiscriminately anonymizing everything would cause heap dump analyzer
	 * tools like MAT to falsely report a massive number of unreferenced ("dead") objects, significantly undermining
	 * the analytical value of the anonymized dump.</p>
	 * <p>The method calls itself recursively until all superclasses (if any) up to the top of the hierarchy have been
	 * traversed. The resulting array orders the data types byte-by-byte starting with the instance variables of the class
	 * itself, followed by those of its immediate superclass, then its superclass's superclass, and so forth.</p>
	 *
	 * @param classId The unique ID of the class whose instance variable types are to be determined, as defined in the
	 *                {@code HPROF_GC_CLASS_DUMP} segment.
	 * @return An array containing the data types of all instance variables of the specified class and all its superclasses.
	 *         Returns an empty array if neither the class nor any of its superclasses possess any instance variables (rare,
	 *         but valid).
	 * @throws IOException If no metadata can be found for the given class ID, indicating that the class metadata is missing
	 *                     from the dump (an invalid state).
	 */
	protected byte[] determineInstanceFieldTypes(final long classId) throws IOException {

		if(classId == 0) {
			return new byte[0];
		}
		
		final ClassMetaInfo classInfo = classInfoMap.get(classId);
		if(classInfo == null) {
			throw new IOException(String.format("Class dump for class ID %d is missing", classId));
		}
		
		final byte[] instanceFieldTypes = classInfo.getInstanceFieldTypes();
		final byte[] superInstanceFieldTypes = determineInstanceFieldTypes(classInfo.getSuperClassId());
		final byte[] fullInstanceFieldTypes = new byte[instanceFieldTypes.length + superInstanceFieldTypes.length];
		
		for(int i=0; i < instanceFieldTypes.length; i++) {
			fullInstanceFieldTypes[i] = instanceFieldTypes[i];
		}
		
		for(int i=0, j = instanceFieldTypes.length; i < superInstanceFieldTypes.length; i++, j++) {
			fullInstanceFieldTypes[j] = superInstanceFieldTypes[i];
		}
		
		return fullInstanceFieldTypes;
	}
	
	/**
	 * Writes a specified number of anonymized bytes to the target file.
	 *
	 * @param numBytes The number of anonymized bytes to write to the target file.
	 * @throws IOException If an error occurs while writing the anonymized data.
	 */
	protected void writeAnonymizedData(final long numBytes) throws IOException {

		for(long j=0; j < numBytes;) {
			final int bytesToWrite = (int) Math.min((numBytes - j), anonymizedDataBuffer.length);
			outStream.write(anonymizedDataBuffer, 0, bytesToWrite);
			j += bytesToWrite;
		}
	}
	
	/**
	 * Interprets the elements of the provided array as data types matching those in the heap dump, determines their size in bytes,
	 * and formats them into a string. This string is generated solely for traceability of the anonymizer tool's operations and,
	 * for performance reasons, is created only if the option {@code -vv|--ultraverbose} is used.
	 *
	 * @param buffer A byte array containing data types.
	 * @return A human-readable string containing the byte sizes of all provided data types, or an empty string if the option
	 * {@code -vv|--ultraverbose} is not used.
	 * @throws IOException If the array contains an unknown data type that cannot be resolved.
	 */
	protected String toDataTypeSizesString(final byte[] buffer) throws IOException {
		
		if(logger.isUltraVerboseMode()) {
			
			if ( buffer.length > 0 ) {
				
				final StringBuilder builder = new StringBuilder(buffer.length * 2);
				for(byte b : buffer) {
					builder.append(getDataTypeSize(b));
					builder.append(' ');
				}
				
				return builder.toString();
			}
		}
		
		return "";
	}
	
	/**
	 * Converts the values of the provided array directly into a string representation. This string is generated solely
	 * for traceability of the anonymizer tool's operations and, for performance reasons, is created only if the option
	 * {@code -vv|--ultraverbose} is used.
	 *
	 * @param buffer A byte array whose values are to be converted into a string representation.
	 * @return A human-readable string containing the values of all array elements, or an empty string if the option
	 * {@code -vv|--ultraverbose} is not used.
	 */
	protected String toByteValueString(final byte[] buffer) {
		
		if(logger.isUltraVerboseMode()) {
		
			final StringBuilder builder = new StringBuilder(buffer.length * 2);
			for(byte b : buffer) {
				builder.append(b);
				builder.append(' ');
			}
			
			return builder.toString();
			
		} 

		return "";
	}
}
