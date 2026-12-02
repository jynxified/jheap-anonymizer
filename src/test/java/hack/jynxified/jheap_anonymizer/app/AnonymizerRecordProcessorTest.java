package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.mockito.stubbing.Answer;

import hack.jynxified.jheap_anonymizer.cli.Logger;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;
import hack.jynxified.jheap_anonymizer.ioc.ObjectRegistrar;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AnonymizerRecordProcessorTest {

    @Mock
    private Logger loggerMock;

    @Mock
    private HprofInputStream inStreamMock;

    @Mock
    private HprofOutputStream outStreamMock;

    @Mock
    private ParamsMixin paramsMixinMock;

    @Mock
    private HprofRecord recordMock;

    /** Fixed name hash key, so that tests can compute the expected anonymized names. */
    private static final byte[] FIXED_NAME_HASH_KEY = new byte[AnonymizerRecordProcessor.NAME_HASH_KEY_LENGTH];

    /**
     * Computes the hex-encoded HMAC-SHA256 of the given text, as the processor does for names.
     *
     * @param key The HMAC key.
     * @param text The text to hash.
     * @return The hex-encoded HMAC-SHA256.
     * @throws Exception If HMAC-SHA256 is not available.
     */
    private static String hmacSha256Hex(final byte[] key, final String text) throws Exception {
        final Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(text.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Computes the hex-encoded plain (unkeyed) SHA-256 of the given text, which a dictionary attack would compare.
     *
     * @param text The text to hash.
     * @return The hex-encoded SHA-256.
     * @throws Exception If SHA-256 is not available.
     */
    private static String plainSha256Hex(final String text) throws Exception {
        return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }

    @BeforeEach
    void setUpRegistry() throws Exception {
        Field registryField = ObjectRegistrar.class.getDeclaredField("registry");
        registryField.setAccessible(true);
        Map<?, ?> registry = (Map<?, ?>) registryField.get(null);
        registry.clear();

        ObjectRegistrar.register(loggerMock, paramsMixinMock);
        when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
    }

    @Nested
    class ConstructorTests {

        @Test
        void shouldInitializeSuccessfullyWithStandardLevel() throws IOException {
            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            assertThat(processor).isNotNull();
            assertThat(processor.getTotalBytesAnonymized()).isEqualTo(0L);
        }

        @Test
        void shouldInitializeSuccessfullyWithMaximumLevel() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            assertThat(processor).isNotNull();
        }

        @Test
        void shouldThrowExceptionWhenLoggerNotRegistered() throws Exception {
            Field registryField = ObjectRegistrar.class.getDeclaredField("registry");
            registryField.setAccessible(true);
            ((Map<?, ?>) registryField.get(null)).clear();

            assertThatThrownBy(() -> new AnonymizerRecordProcessor(inStreamMock, outStreamMock))
                    .isInstanceOf(IllegalStateException.class);
        }
    }

    @Nested
    class ProcessDumpRecordRoutingTests {

        @Test
        void shouldProcessUtf8NamesWhenRecordTypeIsHprofUtf8AndLevelIsMaximum() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            when(recordMock.isType(TopLevelRecordType.HPROF_UTF8)).thenReturn(true);
            when(recordMock.isSubRecord()).thenReturn(false);
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(20);

            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(100L);
            when(inStreamMock.read(12)).thenReturn("com/example/Test".getBytes());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeRecord(any(HprofRecord.class));
            verify(outStreamMock).writeIdentifier(100L);
            verify(outStreamMock).write(any(byte[].class));
        }

        @Test
        void shouldDelegateToGcRootUnknown() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN);
            when(inStreamMock.readIdentifier()).thenReturn(12345L);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeRecord(recordMock);
            verify(outStreamMock).writeIdentifier(12345L);
        }

        @Test
        void shouldDelegateToGcRootThreadObject() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_THREAD_OBJ);
            when(inStreamMock.readIdentifier()).thenReturn(100L);
            when(inStreamMock.readInt()).thenReturn(1, 2);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(100L);
            verify(outStreamMock).writeInt(1);
            verify(outStreamMock).writeInt(2);
        }

        @Test
        void shouldDelegateToGcRootJniGlobal() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL);
            when(inStreamMock.readIdentifier()).thenReturn(100L, 200L);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(100L);
            verify(outStreamMock).writeIdentifier(200L);
        }

        @Test
        void shouldDelegateToGcRootJniLocal() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_JNI_LOCAL);
            when(inStreamMock.readIdentifier()).thenReturn(100L);
            when(inStreamMock.readInt()).thenReturn(10, -1);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(100L);
            verify(outStreamMock).writeInt(10);
            verify(outStreamMock).writeInt(-1);
        }

        @Test
        void shouldDelegateToGcRootJavaFrame() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_JAVA_FRAME);
            when(inStreamMock.readIdentifier()).thenReturn(500L);
            when(inStreamMock.readInt()).thenReturn(5, 12);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(500L);
            verify(outStreamMock).writeInt(5);
            verify(outStreamMock).writeInt(12);
        }

        @Test
        void shouldDelegateToGcRootNativeStack() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_NATIVE_STACK);
            when(inStreamMock.readIdentifier()).thenReturn(700L);
            when(inStreamMock.readInt()).thenReturn(3);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(700L);
            verify(outStreamMock).writeInt(3);
        }

        @Test
        void shouldDelegateToGcRootStickyClass() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_STICKY_CLASS);
            when(inStreamMock.readIdentifier()).thenReturn(800L);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(800L);
        }

        @Test
        void shouldDelegateToGcRootThreadBlock() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_THREAD_BLOCK);
            when(inStreamMock.readIdentifier()).thenReturn(900L);
            when(inStreamMock.readInt()).thenReturn(4);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(900L);
            verify(outStreamMock).writeInt(4);
        }

        @Test
        void shouldDelegateToGcRootMonitorUsed() throws IOException {
            setupMockRecord(SubLevelRecordType.HPROF_GC_ROOT_MONITOR_USED);
            when(inStreamMock.readIdentifier()).thenReturn(1000L);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeIdentifier(1000L);
        }

        @Test
        void shouldCopyUnrecognizedRecordBodyUnchanged() throws IOException {
            setupMockRecord(TopLevelRecordType.HPROF_START_THREAD);
            when(recordMock.getBodySize()).thenReturn(16);
            byte[] rawBytes = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
            when(inStreamMock.read(16)).thenReturn(rawBytes);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeRecord(recordMock);
            verify(outStreamMock).write(rawBytes);
        }

        @Test
        void shouldReturnEarlyForHeapDumpAndHeapDumpSegmentContainers() throws IOException {
            setupMockRecord(TopLevelRecordType.HPROF_HEAP_DUMP);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processDumpRecord(recordMock);

            verify(outStreamMock).writeRecord(recordMock);
            verify(inStreamMock, never()).read(anyInt());
        }

        private void setupMockRecord(RecordType type) {
            when(recordMock.isSubRecord()).thenReturn(false);
            when(recordMock.getRecordType()).thenReturn(type);
            when(recordMock.getBodySize()).thenReturn(10);
            when(recordMock.getStartPos()).thenReturn(0L);
            
            doAnswer(new Answer<Boolean>() {

				@Override
				public Boolean answer(final InvocationOnMock invocation) throws Throwable {
					
					final Object rawArgument = invocation.getArgument(0);
					if (rawArgument instanceof Object[] rawRecordTypes) {
				        for (Object rawRecordType : rawRecordTypes) {
				            if (rawRecordType instanceof RecordType recordType) {
				                if (recordType.equals(type)) {
				                    return true;
				                }
				            }
				        }
				    } else if(rawArgument instanceof RecordType recordType) {
				    	return recordType.equals(type);
				    }
					
					
					return false;
				}
				
			}).when(recordMock).isType(any(RecordType[].class));
            
            when(recordMock.isType(type)).thenReturn(true);
        }
    }

    /**
     * Tests for the secret per-file key that makes anonymized names resistant to dictionary attacks.
     */
    @Nested
    class NameHashKeyTests {

        private static final String CLASS_NAME = "com/example/secretcorp/PayrollService";

        /**
         * Creates a processor at MAXIMUM level, either with a random key ({@code key == null}) or the given key.
         *
         * @param key The name hash key, or {@code null} for the public constructor with a random key.
         * @return The new processor.
         * @throws IOException If the processor fails to initialize.
         */
        private AnonymizerRecordProcessor createMaximumProcessor(final byte[] key) throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            return key == null
                    ? new AnonymizerRecordProcessor(inStreamMock, outStreamMock)
                    : new AnonymizerRecordProcessor(inStreamMock, outStreamMock, key);
        }

        /**
         * Anonymizes the given class name with the given processor.
         *
         * @param processor The processor.
         * @param className The class name in internal form.
         * @return The anonymized class name.
         */
        private String anonymize(final AnonymizerRecordProcessor processor, final String className) {
            return new String(processor.anonymizeClassName(className.getBytes(StandardCharsets.UTF_8)),
                    StandardCharsets.UTF_8);
        }

        /** Verifies that a name cannot be recovered by comparing it with the plain SHA-256 of a guessed name. */
        @Test
        @DisplayName("Anonymized name differs from the unkeyed SHA-256 of the original name")
        void shouldNotMatchPlainSha256WhenNameIsAnonymized() throws Exception {
            // Given
            final AnonymizerRecordProcessor processor = createMaximumProcessor(null);

            // When
            final String anonymized = anonymize(processor, CLASS_NAME);

            // Then
            assertThat(anonymized)
                    .matches("class_[0-9a-f]{64}")
                    .isNotEqualTo("class_" + plainSha256Hex(CLASS_NAME));
        }

        /** Verifies that every processor, i.e. every heap dump file, gets its own random key. */
        @Test
        @DisplayName("Two processors with random keys anonymize the same name differently")
        void shouldProduceDifferentNamesWhenProcessorsUseRandomKeys() throws Exception {
            // Given
            final AnonymizerRecordProcessor firstProcessor = createMaximumProcessor(null);
            final AnonymizerRecordProcessor secondProcessor = createMaximumProcessor(null);

            // When
            final String firstAnonymized = anonymize(firstProcessor, CLASS_NAME);
            final String secondAnonymized = anonymize(secondProcessor, CLASS_NAME);

            // Then
            assertThat(firstAnonymized).isNotEqualTo(secondAnonymized);
        }

        /** Verifies that names stay consistent within one heap dump file, so that references keep working. */
        @Test
        @DisplayName("One processor anonymizes the same name identically every time")
        void shouldProduceSameNameWhenSameProcessorAnonymizesTwice() throws Exception {
            // Given
            final AnonymizerRecordProcessor processor = createMaximumProcessor(null);

            // When
            final String firstAnonymized = anonymize(processor, CLASS_NAME);
            final String secondAnonymized = anonymize(processor, CLASS_NAME);

            // Then
            assertThat(firstAnonymized).isEqualTo(secondAnonymized);
        }

        /** Verifies that the given key is used as HMAC-SHA256 key. */
        @Test
        @DisplayName("Given key yields the HMAC-SHA256 of the name")
        void shouldUseHmacSha256WithGivenKeyWhenKeyIsProvided() throws Exception {
            // Given
            final byte[] key = new byte[AnonymizerRecordProcessor.NAME_HASH_KEY_LENGTH];
            Arrays.fill(key, (byte) 0x5A);
            final AnonymizerRecordProcessor processor = createMaximumProcessor(key);

            // When
            final String anonymized = anonymize(processor, CLASS_NAME);

            // Then
            assertThat(anonymized).isEqualTo("class_" + hmacSha256Hex(key, CLASS_NAME));
        }

        /** Verifies that a missing key is rejected. */
        @Test
        @DisplayName("Null key is rejected")
        void shouldThrowNullPointerExceptionWhenKeyIsNull() {
            // Given
            final byte[] key = null;

            // When / Then
            assertThatThrownBy(() -> new AnonymizerRecordProcessor(inStreamMock, outStreamMock, key))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessageContaining("nameHashKey");
        }

        /**
         * Verifies that keys shorter than the minimum length are rejected.
         *
         * @param length The key length in bytes.
         */
        @ParameterizedTest
        @ValueSource(ints = { 0, 1, AnonymizerRecordProcessor.NAME_HASH_KEY_LENGTH - 1 })
        @DisplayName("Too short keys are rejected")
        void shouldThrowIllegalArgumentExceptionWhenKeyIsTooShort(final int length) {
            // Given
            final byte[] key = new byte[length];

            // When / Then
            assertThatThrownBy(() -> new AnonymizerRecordProcessor(inStreamMock, outStreamMock, key))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("at least " + AnonymizerRecordProcessor.NAME_HASH_KEY_LENGTH);
        }

        /**
         * Verifies that keys of at least the minimum length are accepted.
         *
         * @param length The key length in bytes.
         */
        @ParameterizedTest
        @ValueSource(ints = { AnonymizerRecordProcessor.NAME_HASH_KEY_LENGTH, 64 })
        @DisplayName("Keys of at least the minimum length are accepted")
        void shouldAcceptKeyWhenKeyHasAtLeastMinimumLength(final int length) throws Exception {
            // Given
            final byte[] key = new byte[length];

            // When
            final AnonymizerRecordProcessor processor = createMaximumProcessor(key);

            // Then
            assertThat(anonymize(processor, CLASS_NAME)).isEqualTo("class_" + hmacSha256Hex(key, CLASS_NAME));
        }
    }

    @Nested
    class Utf8NamesAnonymizationTests {

        @Test
        void shouldHashAndPrefixClassNameWhenIdentifierIsClassifiedAsClassName() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(42L);

            String originalPath = "com/example/MyClass";
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(8 + originalPath.length());
            when(inStreamMock.read(originalPath.length())).thenReturn(originalPath.getBytes());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.identifierKinds.put(42L, AnonymizerRecordProcessor.IdentifierKind.CLASS_NAME);

            processor.processUtf8Names(recordMock);

            ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
            verify(outStreamMock).write(captor.capture());
            String writtenUtf8 = new String(captor.getValue());

            assertThat(writtenUtf8)
                    .doesNotContain("com/example/MyClass")
                    .startsWith("class_")
                    .hasSize("class_".length() + 64); // prefix + HMAC-SHA256 hex length
        }

        @Test
        void shouldHashAndPrefixMethodNameWhenIdentifierIsClassifiedAsMethodName() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(43L);

            String methodName = "doSomethingSensitive";
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(8 + methodName.length());
            when(inStreamMock.read(methodName.length())).thenReturn(methodName.getBytes());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.identifierKinds.put(43L, AnonymizerRecordProcessor.IdentifierKind.METHOD_NAME);

            processor.processUtf8Names(recordMock);

            ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
            verify(outStreamMock).write(captor.capture());
            String writtenUtf8 = new String(captor.getValue());

            assertThat(writtenUtf8)
                    .doesNotContain(methodName)
                    .startsWith("method_")
                    .hasSize("method_".length() + 64);
        }

        @Test
        void shouldHashAndPrefixVariableNameWhenIdentifierIsClassifiedAsVariableName() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(44L);

            String fieldName = "accountBalance";
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(8 + fieldName.length());
            when(inStreamMock.read(fieldName.length())).thenReturn(fieldName.getBytes());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.identifierKinds.put(44L, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME);

            processor.processUtf8Names(recordMock);

            ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
            verify(outStreamMock).write(captor.capture());
            String writtenUtf8 = new String(captor.getValue());

            assertThat(writtenUtf8)
                    .doesNotContain(fieldName)
                    .startsWith("variable_")
                    .hasSize("variable_".length() + 64);
        }

        @Test
        void shouldHashSignatureLikeContentWithoutPreservingItWhenIdentifierIsUnclassified() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(45L);

            String signature = "(Ljava/lang/String;I)V";
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(8 + signature.length());
            when(inStreamMock.read(signature.length())).thenReturn(signature.getBytes());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processUtf8Names(recordMock);

            ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
            verify(outStreamMock).write(captor.capture());
            String writtenUtf8 = new String(captor.getValue());

            // Unlike before, signatures are no longer special-cased: no prefix, since the method
            // signature ID itself is never classified, and the original content is fully hashed away.
            assertThat(writtenUtf8)
                    .doesNotContain(signature)
                    .hasSize(64);
        }

        @Test
        void shouldAnonymizeArbitraryTextInUtf8RecordWithSha256WhenIdentifierIsUnclassified() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(46L);

            String arbitraryText = "Sensitive User Password123";
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(8 + arbitraryText.length());
            when(inStreamMock.read(arbitraryText.length())).thenReturn(arbitraryText.getBytes());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processUtf8Names(recordMock);

            ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
            verify(outStreamMock).write(captor.capture());
            String writtenUtf8 = new String(captor.getValue());

            assertThat(writtenUtf8)
                    .doesNotContain("Sensitive User Password123")
                    .hasSize(64);
        }
    }

    @Nested
    class ClassDumpProcessingTests {

        @Test
        void shouldProcessClassDumpAndStoreMetaInfo() throws IOException {
            when(inStreamMock.readIdentifier()).thenReturn(101L, 100L, 200L, 300L, 400L, 500L, 600L, 1000L, 1001L);
            when(inStreamMock.readInt()).thenReturn(10, 32);
            when(inStreamMock.readShort()).thenReturn((short) 1, (short) 1, (short) 1);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.INTEGER.getTypeId(), (byte) DataType.OBJECT.getTypeId(), (byte) DataType.INTEGER.getTypeId());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processClassDump();

            verify(outStreamMock).writeIdentifier(101L);
            verify(outStreamMock).writeIdentifier(100L);
            verify(outStreamMock).writeInt(32);
        }

        @Test
        void shouldAnonymizeConstantPoolAndStaticFieldsAtExtendedLevel() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.EXTENDED);

            when(inStreamMock.readShort()).thenReturn((short) 1);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.INTEGER.getTypeId());
            when(inStreamMock.getIdentifierSize()).thenReturn(8);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processClassDumpConstantPool();

            verify(inStreamMock).skip(4);
            verify(outStreamMock, atLeastOnce()).write(any(byte[].class), anyInt(), anyInt());
        }

        @Test
        void shouldNotAnonymizeObjectReferenceConstantPoolAtExtendedLevel() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.EXTENDED);

            when(inStreamMock.readShort()).thenReturn((short) 1);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.OBJECT.getTypeId());
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.read(8)).thenReturn(new byte[8]);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processClassDumpConstantPool();

            verify(inStreamMock, never()).skip(anyInt());
            verify(outStreamMock).write(any(byte[].class));
        }
    }

    @Nested
    class InstanceAndPrimitiveArrayDumpTests {

        @Test
        void shouldAnonymizePrimitiveArrayAndIncreaseTotalBytesCount() throws IOException {
            when(inStreamMock.readIdentifier()).thenReturn(999L);
            when(inStreamMock.readInt()).thenReturn(1, 10);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.INTEGER.getTypeId());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processPrimitiveArrayDump();

            assertThat(processor.getTotalBytesAnonymized()).isEqualTo(40L);
            verify(inStreamMock).skip(40);
            verify(outStreamMock, atLeastOnce()).write(any(byte[].class), anyInt(), anyInt());
        }

        @Test
        void shouldNotOverflowWhenComputingTotalBytesForLargePrimitiveArray() throws IOException {
            // numberOfElements * elementDataSize exceeds Integer.MAX_VALUE (2_400_000_000 > 2_147_483_647),
            // which previously wrapped around to a negative int and silently corrupted the skip/anonymization size.
            final int numberOfElements = 300_000_000;
            final long expectedTotalBytes = 2_400_000_000L; // numberOfElements * 8 (LONG), computed in long arithmetic

            when(inStreamMock.readIdentifier()).thenReturn(999L);
            when(inStreamMock.readInt()).thenReturn(1, numberOfElements);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.LONG.getTypeId());

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processPrimitiveArrayDump();

            assertThat(processor.getTotalBytesAnonymized()).isEqualTo(expectedTotalBytes);
            verify(inStreamMock).skip(expectedTotalBytes);

            ArgumentCaptor<Integer> lengthCaptor = ArgumentCaptor.forClass(Integer.class);
            verify(outStreamMock, atLeastOnce()).write(any(byte[].class), anyInt(), lengthCaptor.capture());
            long totalBytesWritten = lengthCaptor.getAllValues().stream().mapToLong(Integer::longValue).sum();
            assertThat(totalBytesWritten).isEqualTo(expectedTotalBytes);
        }

        @Test
        void shouldProcessObjectArrayDumpWithoutAnonymization() throws IOException {
            when(inStreamMock.readIdentifier()).thenReturn(100L, 200L, 300L, 400L);
            when(inStreamMock.readInt()).thenReturn(1, 2);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processObjectArrayDump();

            verify(outStreamMock).writeIdentifier(100L);
            verify(outStreamMock).writeIdentifier(200L);
            verify(outStreamMock).writeIdentifier(300L);
            verify(outStreamMock).writeIdentifier(400L);
            verify(inStreamMock, never()).skip(anyInt());
        }

        @Test
        void shouldThrowExceptionWhenInstanceDumpBytesMismatch() throws IOException {
            when(inStreamMock.readIdentifier()).thenReturn(500L, 101L);
            when(inStreamMock.readInt()).thenReturn(0, 100);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            assertThatThrownBy(processor::processInstanceDump)
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("Class dump for class ID 101 is missing");
        }
    }

    @Nested
    class DataTypeAndHelperMethodTests {

        @ParameterizedTest(name = "type={0} -> expectedSize={1}")
        @CsvSource({
                "4, 1",   // BOOLEAN
                "8, 1",   // BYTE
                "5, 2",   // CHAR
                "9, 2",   // SHORT
                "6, 4",   // FLOAT
                "10, 4",  // INTEGER
                "7, 8",   // DOUBLE
                "11, 8",  // LONG
                "2, 8",   // OBJECT
                "1, 8"    // ARRAY
        })
        void shouldReturnCorrectDataTypeSizes(byte dataType, int expectedSize) throws IOException {
            when(inStreamMock.getIdentifierSize()).thenReturn(8);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            int size = processor.getDataTypeSize(dataType);

            assertThat(size).isEqualTo(expectedSize);
        }

        @Test
        void shouldReturnIdentifierSizeForObjectDataType() throws IOException {
            when(inStreamMock.getIdentifierSize()).thenReturn(8);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            int size = processor.getDataTypeSize((byte) DataType.OBJECT.getTypeId());

            assertThat(size).isEqualTo(8);
        }

        @Test
        void shouldThrowExceptionForUnknownDataType() throws IOException {
            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            assertThatThrownBy(() -> processor.getDataTypeSize((byte) 99))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("Unknown data type");
        }

        @Test
        void shouldDetermineInstanceFieldTypesRecursively() throws IOException {
            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            byte[] result = processor.determineInstanceFieldTypes(0L);

            assertThat(result).isEmpty();
        }

        @Test
        void shouldReturnEmptyStringInNonUltraVerboseMode() throws IOException {
            when(loggerMock.isUltraVerboseMode()).thenReturn(false);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            String typeSizesStr = processor.toDataTypeSizesString(new byte[]{4, 7, 11});
            String byteValuesStr = processor.toByteValueString(new byte[]{10, 20, 30});

            assertThat(typeSizesStr).isEmpty();
            assertThat(byteValuesStr).isEmpty();
        }

        @Test
        void shouldReturnFormattedStringInUltraVerboseMode() throws IOException {
            when(loggerMock.isUltraVerboseMode()).thenReturn(true);

            AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);

            String typeSizesStr = processor.toDataTypeSizesString(new byte[]{4, 7, 10});
            String byteValuesStr = processor.toByteValueString(new byte[]{10, 20, 30});

            assertThat(typeSizesStr).isEqualTo("1 8 4 ");
            assertThat(byteValuesStr).isEqualTo("10 20 30 ");
        }
    }

    /**
     * Tests for {@link AnonymizerRecordProcessor#prescanDumpRecord(HprofRecord)}. The processor reads from a real
     * {@link HprofInputStream} over an in-memory dump, so that the exact byte layout of each record is verified: any
     * record that is skipped with a wrong length desynchronizes the stream and makes subsequent records unreadable.
     */
    @Nested
    class PrescanIdentifierKindsTests {

        private static final long CLASS_NAME_ID = 1L;
        private static final long METHOD_NAME_ID = 2L;
        private static final long SIGNATURE_ID = 3L;
        private static final long SOURCE_FILE_ID = 4L;
        private static final long STATIC_FIELD_NAME_ID = 5L;
        private static final long INSTANCE_FIELD_NAME_ID_1 = 6L;
        private static final long INSTANCE_FIELD_NAME_ID_2 = 7L;
        private static final long UNREFERENCED_NAME_ID = 8L;

        /**
         * Creates a processor on the given stream and pre-scans all of its records, the same way
         * {@code JHeapAnonymizerApplication.processHeapDumps()} does.
         */
        private AnonymizerRecordProcessor prescanAll(final HprofInputStream stream) throws IOException {
            final AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(stream, outStreamMock);
            HprofRecord record;
            while ((record = stream.nextRecord()) != null) {
                processor.prescanDumpRecord(record);
            }
            return processor;
        }

        @Test
        void shouldClassifyClassMethodAndVariableNamesAndLeaveOthersUnclassified() throws Exception {
            final long classId = 100L;

            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .utf8(CLASS_NAME_ID, "com/example/Secret")
                    .utf8(METHOD_NAME_ID, "doWork")
                    .utf8(SIGNATURE_ID, "()V")
                    .utf8(SOURCE_FILE_ID, "Secret.java")
                    .utf8(STATIC_FIELD_NAME_ID, "SECRET_CONSTANT")
                    .utf8(INSTANCE_FIELD_NAME_ID_1, "password")
                    .utf8(INSTANCE_FIELD_NAME_ID_2, "pin")
                    .utf8(UNREFERENCED_NAME_ID, "some string value")
                    .loadClass(1, classId, CLASS_NAME_ID)
                    .frame(10L, METHOD_NAME_ID, SIGNATURE_ID, SOURCE_FILE_ID)
                    .heapDumpSegment(
                            HprofTestDumpBuilder.classDump(classId, 0L,
                                    new long[] { STATIC_FIELD_NAME_ID },
                                    new long[] { INSTANCE_FIELD_NAME_ID_1, INSTANCE_FIELD_NAME_ID_2 }))
                    .heapDumpEnd();

            final AnonymizerRecordProcessor processor;

            try (HprofInputStream scanStream = dump.toInputStream()) {
                processor = prescanAll(scanStream);
            }

            assertThat(processor.identifierKinds)
                    .containsEntry(CLASS_NAME_ID, AnonymizerRecordProcessor.IdentifierKind.CLASS_NAME)
                    .containsEntry(METHOD_NAME_ID, AnonymizerRecordProcessor.IdentifierKind.METHOD_NAME)
                    .containsEntry(STATIC_FIELD_NAME_ID, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME)
                    .containsEntry(INSTANCE_FIELD_NAME_ID_1, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME)
                    .containsEntry(INSTANCE_FIELD_NAME_ID_2, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME)
                    .doesNotContainKeys(SIGNATURE_ID, SOURCE_FILE_ID, UNREFERENCED_NAME_ID)
                    .hasSize(5);
        }

        @Test
        void shouldSkipAllOtherSubRecordsWithCorrectLengthAndConsumeWholeDump() throws Exception {
            final long classId = 100L;

            // The class dump comes last within the segment: it can only be classified if every preceding
            // sub-record has been skipped with exactly the right number of bytes.
            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .utf8(INSTANCE_FIELD_NAME_ID_1, "password")
                    .heapDumpSegment(
                            HprofTestDumpBuilder.gcRootUnknown(1L),
                            HprofTestDumpBuilder.gcRootJniGlobal(2L, 3L),
                            HprofTestDumpBuilder.gcRootThreadObject(4L),
                            HprofTestDumpBuilder.gcRootNativeStack(5L),
                            HprofTestDumpBuilder.instanceDump(200L, classId, 11, 22, 33),
                            HprofTestDumpBuilder.objectArrayDump(300L, 301L, 200L, 201L, 202L),
                            HprofTestDumpBuilder.intArrayDump(400L, 1, 2, 3, 4, 5),
                            HprofTestDumpBuilder.classDump(classId, 0L, new long[0], new long[] { INSTANCE_FIELD_NAME_ID_1 }))
                    .heapDumpEnd();

            final AnonymizerRecordProcessor processor;

            try (HprofInputStream scanStream = dump.toInputStream()) {
                processor = prescanAll(scanStream);

                assertThat(scanStream.getBytesReadInTotal()).isEqualTo(dump.build().length);
                assertThat(scanStream.nextRecord()).isNull();
            }

            assertThat(processor.identifierKinds)
                    .containsExactly(Map.entry(INSTANCE_FIELD_NAME_ID_1, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME));
        }

        @Test
        void shouldNotWriteAnythingToOutputStream() throws Exception {
            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .utf8(CLASS_NAME_ID, "com/example/Secret")
                    .loadClass(1, 100L, CLASS_NAME_ID)
                    .frame(10L, METHOD_NAME_ID, SIGNATURE_ID, SOURCE_FILE_ID)
                    .heapDumpSegment(
                            HprofTestDumpBuilder.classDump(100L, 0L, 1, new long[] { STATIC_FIELD_NAME_ID },
                                    new long[] { INSTANCE_FIELD_NAME_ID_1 }),
                            HprofTestDumpBuilder.instanceDump(200L, 100L, 42),
                            HprofTestDumpBuilder.intArrayDump(300L, 1, 2, 3))
                    .heapDumpEnd();

            try (HprofInputStream scanStream = dump.toInputStream()) {
                prescanAll(scanStream);
            }

            verifyNoInteractions(outStreamMock);
        }

        @Test
        void shouldLeaveIdentifierKindsEmptyForDumpWithoutRecords() throws Exception {
            final AnonymizerRecordProcessor processor;

            try (HprofInputStream scanStream = new HprofTestDumpBuilder().toInputStream()) {
                processor = prescanAll(scanStream);
            }

            assertThat(processor.identifierKinds).isEmpty();
        }

        @Test
        void shouldClassifyAllInstanceFieldsWhenCountExceedsSignedShortRange() throws Exception {
            // u2 field count of 40,000 is negative when read as a signed short (-25,536).
            final int numberOfInstanceFields = 40_000;
            final long firstNameId = 1_000L;

            final long[] instanceFieldNameIds = new long[numberOfInstanceFields];
            for (int i = 0; i < numberOfInstanceFields; i++) {
                instanceFieldNameIds[i] = firstNameId + i;
            }

            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .heapDumpSegment(HprofTestDumpBuilder.classDump(100L, 0L, new long[0], instanceFieldNameIds))
                    .heapDumpEnd();

            final AnonymizerRecordProcessor processor;

            try (HprofInputStream scanStream = dump.toInputStream()) {
                processor = prescanAll(scanStream);

                assertThat(scanStream.getBytesReadInTotal()).isEqualTo(dump.build().length);
            }

            assertThat(processor.identifierKinds)
                    .hasSize(numberOfInstanceFields)
                    .containsEntry(firstNameId, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME)
                    .containsEntry(firstNameId + numberOfInstanceFields - 1, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME);
        }

        @Test
        void shouldClassifyAllStaticFieldsWhenCountExceedsSignedShortRange() throws Exception {
            // u2 field count of 40,000 is negative when read as a signed short (-25,536).
            final int numberOfStaticFields = 40_000;
            final long firstNameId = 1_000L;

            final long[] staticFieldNameIds = new long[numberOfStaticFields];
            for (int i = 0; i < numberOfStaticFields; i++) {
                staticFieldNameIds[i] = firstNameId + i;
            }

            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .heapDumpSegment(HprofTestDumpBuilder.classDump(100L, 0L, staticFieldNameIds, new long[0]))
                    .heapDumpEnd();

            final AnonymizerRecordProcessor processor;

            try (HprofInputStream scanStream = dump.toInputStream()) {
                processor = prescanAll(scanStream);

                assertThat(scanStream.getBytesReadInTotal()).isEqualTo(dump.build().length);
            }

            assertThat(processor.identifierKinds)
                    .hasSize(numberOfStaticFields)
                    .containsEntry(firstNameId, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME)
                    .containsEntry(firstNameId + numberOfStaticFields - 1, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME);
        }

        @Test
        void shouldSkipAllConstantPoolEntriesWhenCountExceedsSignedShortRange() throws Exception {
            // u2 constant pool size of 40,000 is negative when read as a signed short (-25,536). The constant pool
            // does not contain any names, so correct skipping is verified via the static and instance field that
            // follow it: they can only be classified if all constant pool entries have been consumed.
            final int constantPoolSize = 40_000;

            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .heapDumpSegment(HprofTestDumpBuilder.classDump(100L, 0L, constantPoolSize,
                            new long[] { STATIC_FIELD_NAME_ID }, new long[] { INSTANCE_FIELD_NAME_ID_1 }))
                    .heapDumpEnd();

            final AnonymizerRecordProcessor processor;

            try (HprofInputStream scanStream = dump.toInputStream()) {
                processor = prescanAll(scanStream);

                assertThat(scanStream.getBytesReadInTotal()).isEqualTo(dump.build().length);
            }

            assertThat(processor.identifierKinds).containsOnly(
                    Map.entry(STATIC_FIELD_NAME_ID, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME),
                    Map.entry(INSTANCE_FIELD_NAME_ID_1, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME));
        }
    }

    /**
     * HPROF stores the number of constant pool entries, static fields and instance fields as unsigned 2-byte values
     * (u2, 0-65535). Values above 32,767 are negative when read via {@link HprofInputStream#readShort()} and must be
     * converted with {@link Short#toUnsignedInt(short)} for loop bounds, array sizes and logging, while the raw value is
     * written back unchanged.
     */
    @Nested
    class UnsignedFieldCountTests {

        private static final int COUNT_ABOVE_SIGNED_SHORT_RANGE = 40_000;
        private static final short RAW_COUNT = (short) COUNT_ABOVE_SIGNED_SHORT_RANGE; // -25,536

        @Test
        void shouldProcessAllConstantPoolEntriesWhenCountExceedsSignedShortRange() throws IOException {
            // First readShort() call returns the count, all following calls return the constant pool index.
            when(inStreamMock.readShort()).thenReturn(RAW_COUNT, (short) 0);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.INTEGER.getTypeId());
            when(inStreamMock.read(4)).thenReturn(new byte[4]);

            final AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processClassDumpConstantPool();

            verify(outStreamMock).writeShort(RAW_COUNT);
            verify(inStreamMock, times(COUNT_ABOVE_SIGNED_SHORT_RANGE)).readByte();
            verify(inStreamMock, times(COUNT_ABOVE_SIGNED_SHORT_RANGE)).read(4);
            verify(loggerMock).debug(contains("constant pool value(s)"),
                    eq(COUNT_ABOVE_SIGNED_SHORT_RANGE), eq(0), eq(4 * COUNT_ABOVE_SIGNED_SHORT_RANGE));
        }

        @Test
        void shouldProcessAllStaticFieldsWhenCountExceedsSignedShortRange() throws IOException {
            when(inStreamMock.readShort()).thenReturn(RAW_COUNT);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.INTEGER.getTypeId());
            when(inStreamMock.read(4)).thenReturn(new byte[4]);

            final AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processClassDumpStaticFields();

            verify(outStreamMock).writeShort(RAW_COUNT);
            verify(inStreamMock, times(COUNT_ABOVE_SIGNED_SHORT_RANGE)).readIdentifier();
            verify(inStreamMock, times(COUNT_ABOVE_SIGNED_SHORT_RANGE)).readByte();
            verify(loggerMock).debug(contains("static field value(s)"),
                    eq(COUNT_ABOVE_SIGNED_SHORT_RANGE), eq(0), eq(4 * COUNT_ABOVE_SIGNED_SHORT_RANGE));
        }

        @Test
        void shouldProcessAllInstanceFieldsWhenCountExceedsSignedShortRange() throws IOException {
            final long classId = 100L;

            when(inStreamMock.readShort()).thenReturn(RAW_COUNT);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.INTEGER.getTypeId());

            final AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processClassDumpInstanceVariables(classId, 0L);

            verify(outStreamMock).writeShort(RAW_COUNT);
            verify(inStreamMock, times(COUNT_ABOVE_SIGNED_SHORT_RANGE)).readIdentifier();
            assertThat(processor.determineInstanceFieldTypes(classId))
                    .hasSize(COUNT_ABOVE_SIGNED_SHORT_RANGE)
                    .containsOnly((byte) DataType.INTEGER.getTypeId());
            verify(loggerMock).trace(contains("instance field(s)"), eq(COUNT_ABOVE_SIGNED_SHORT_RANGE), any());
        }

        @Test
        void shouldHandleMaximumUnsignedCountOf65535() throws IOException {
            final short rawMaxCount = (short) 0xFFFF; // -1 as signed short

            when(inStreamMock.readShort()).thenReturn(rawMaxCount);
            when(inStreamMock.readByte()).thenReturn((byte) DataType.BOOLEAN.getTypeId());

            final AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock);
            processor.processClassDumpInstanceVariables(100L, 0L);

            verify(outStreamMock).writeShort(rawMaxCount);
            assertThat(processor.determineInstanceFieldTypes(100L)).hasSize(65_535);
        }
    }

    /**
     * Heap dump analyzers such as Memory Analyzer (MAT) identify array classes by a leading '[' in the class name, look
     * up primitive array classes by name, and require {@code java.lang.Class} and {@code java.lang.ClassLoader}. If these
     * names are hashed, MAT substitutes synthetic classes, which changes shallow sizes, retained sizes and the dominator
     * tree. Therefore, JDK class names and the structure of array class names must be preserved at MAXIMUM level.
     */
    @Nested
    class ClassNameAnonymizationTests {

        private AnonymizerRecordProcessor processor;

        @BeforeEach
        void setUpMaximumLevel() throws IOException {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            processor = new AnonymizerRecordProcessor(inStreamMock, outStreamMock, FIXED_NAME_HASH_KEY);
        }

        private String anonymize(final String className) {
            return new String(processor.anonymizeClassName(className.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
        }

        private String keyedHashHex(final String text) throws Exception {
            return hmacSha256Hex(FIXED_NAME_HASH_KEY, text);
        }

        @ParameterizedTest
        @ValueSource(strings = {
                "java/lang/Object",
                "java/lang/Class",
                "java/lang/ClassLoader",
                "java/lang/String",
                "java/lang/ref/WeakReference",
                "java/util/HashMap$Node",
                "java/lang/invoke/LambdaForm$MH+0x0000000801001000",
                "javax/crypto/Cipher",
                "jdk/internal/misc/Unsafe",
                "sun/nio/ch/FileChannelImpl",
                "com/sun/crypto/provider/AESCrypt"
        })
        void shouldKeepJdkClassNames(final String className) {
            assertThat(anonymize(className)).isEqualTo(className);
        }

        @ParameterizedTest
        @ValueSource(strings = {
                "com/example/Secret",
                "com/example/Secret$Inner",
                "javax/servlet/http/HttpServlet", // Third-party package sharing the "javax" prefix
                "javafoo/Bar",                    // Prefix lookalike
                "java/Bar",                       // Package "java" itself is not a JDK package
                "Secret"                          // Unnamed package
        })
        void shouldHashNonJdkClassNames(final String className) throws Exception {
            assertThat(anonymize(className)).isEqualTo("class_" + keyedHashHex(className));
        }

        @ParameterizedTest
        @ValueSource(strings = { "[Z", "[C", "[F", "[D", "[B", "[S", "[I", "[J", "[[I", "[[[B" })
        void shouldKeepPrimitiveArrayClassNames(final String className) {
            assertThat(anonymize(className)).isEqualTo(className);
        }

        @ParameterizedTest
        @ValueSource(strings = { "[Ljava/lang/Object;", "[Ljava/lang/String;", "[[Ljava/util/HashMap$Node;" })
        void shouldKeepJdkObjectArrayClassNames(final String className) {
            assertThat(anonymize(className)).isEqualTo(className);
        }

        @ParameterizedTest
        @CsvSource({
                "'[Lcom/example/Secret;',   '[L',   com/example/Secret",
                "'[[[Lcom/example/Secret;', '[[[L', com/example/Secret",
                "'[LSecret;',               '[L',   Secret"
        })
        void shouldHashOnlyElementClassNameOfObjectArray(final String className, final String expectedStart,
                final String elementClassName) throws Exception {
            assertThat(anonymize(className))
                    .isEqualTo(expectedStart + "class_" + keyedHashHex(elementClassName) + ";")
                    // Must match the anonymized name of the element class itself, so the array remains linked to it.
                    .isEqualTo(expectedStart + anonymize(elementClassName) + ";");
        }

        @ParameterizedTest
        @ValueSource(strings = { "[", "[X", "[L;", "[Lcom/example/Secret", "[IJ" })
        void shouldHashMalformedArrayClassNamesAsAWhole(final String className) throws Exception {
            assertThat(anonymize(className)).isEqualTo("class_" + keyedHashHex(className));
        }

        @Test
        void shouldWriteJdkClassNameUnchangedWithCorrectRecordSize() throws IOException {
            final String className = "java/lang/Class";
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(42L);
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(8 + className.length());
            when(inStreamMock.read(className.length())).thenReturn(className.getBytes(StandardCharsets.UTF_8));

            processor.identifierKinds.put(42L, AnonymizerRecordProcessor.IdentifierKind.CLASS_NAME);
            processor.processUtf8Names(recordMock);

            final ArgumentCaptor<HprofRecord> recordCaptor = ArgumentCaptor.forClass(HprofRecord.class);
            verify(outStreamMock).writeRecord(recordCaptor.capture());
            assertThat(recordCaptor.getValue().getBodySize()).isEqualTo(8 + className.length());

            final ArgumentCaptor<byte[]> contentCaptor = ArgumentCaptor.forClass(byte[].class);
            verify(outStreamMock).write(contentCaptor.capture());
            assertThat(new String(contentCaptor.getValue(), StandardCharsets.UTF_8)).isEqualTo(className);
        }

        @ParameterizedTest
        @EnumSource(value = AnonymizerRecordProcessor.IdentifierKind.class, names = { "UNKNOWN", "METHOD_NAME", "VARIABLE_NAME" })
        void shouldHashJdkLikeContentWhenNotClassifiedAsClassName(final AnonymizerRecordProcessor.IdentifierKind kind)
                throws Exception {
            final String content = "java/lang/Class";
            when(inStreamMock.getIdentifierSize()).thenReturn(8);
            when(inStreamMock.readIdentifier()).thenReturn(42L);
            when(recordMock.getRecordType()).thenReturn(TopLevelRecordType.HPROF_UTF8);
            when(recordMock.getBodySize()).thenReturn(8 + content.length());
            when(inStreamMock.read(content.length())).thenReturn(content.getBytes(StandardCharsets.UTF_8));

            processor.identifierKinds.put(42L, kind);
            processor.processUtf8Names(recordMock);

            final ArgumentCaptor<byte[]> contentCaptor = ArgumentCaptor.forClass(byte[].class);
            verify(outStreamMock).write(contentCaptor.capture());
            assertThat(new String(contentCaptor.getValue(), StandardCharsets.UTF_8))
                    .isEqualTo(kind.getPrefix() + keyedHashHex(content));
        }

        @Test
        void jdkPackagesShouldContainCorePackagesInInternalForm() {
            assertThat(AnonymizerRecordProcessor.JDK_PACKAGES)
                    .contains("java/lang", "java/lang/ref", "java/util", "jdk/internal/misc")
                    .doesNotContain("java.lang", "javax/servlet", "hack/jynxified/jheap_anonymizer/app");
        }
    }

    @Nested
    class IdentifierClassificationPrecedenceTests {

        private static final long SHARED_NAME_ID = 1L;

        private AnonymizerRecordProcessor prescanAll(final HprofTestDumpBuilder dump) throws Exception {
            try (HprofInputStream stream = dump.toInputStream()) {
                final AnonymizerRecordProcessor processor = new AnonymizerRecordProcessor(stream, outStreamMock);
                HprofRecord record;
                while ((record = stream.nextRecord()) != null) {
                    processor.prescanDumpRecord(record);
                }
                return processor;
            }
        }

        @Test
        void shouldKeepClassNameWhenSameStringIsLaterUsedAsFieldName() throws Exception {
            // The JVM stores identical strings once: class "Secret" (unnamed package) and field "Secret" share one ID.
            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .utf8(SHARED_NAME_ID, "Secret")
                    .loadClass(1, 100L, SHARED_NAME_ID)
                    .heapDumpSegment(HprofTestDumpBuilder.classDump(200L, 0L, new long[] { SHARED_NAME_ID }, new long[0]))
                    .heapDumpEnd();

            assertThat(prescanAll(dump).identifierKinds)
                    .containsEntry(SHARED_NAME_ID, AnonymizerRecordProcessor.IdentifierKind.CLASS_NAME);
        }

        @Test
        void shouldOverrideFieldNameWhenSameStringIsLaterUsedAsClassName() throws Exception {
            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .utf8(SHARED_NAME_ID, "Secret")
                    .heapDumpSegment(HprofTestDumpBuilder.classDump(200L, 0L, new long[0], new long[] { SHARED_NAME_ID }))
                    .heapDumpEnd()
                    .loadClass(1, 100L, SHARED_NAME_ID);

            assertThat(prescanAll(dump).identifierKinds)
                    .containsEntry(SHARED_NAME_ID, AnonymizerRecordProcessor.IdentifierKind.CLASS_NAME);
        }

        @Test
        void shouldLetLastUsageWinBetweenMethodAndFieldName() throws Exception {
            final HprofTestDumpBuilder dump = new HprofTestDumpBuilder()
                    .utf8(SHARED_NAME_ID, "secret")
                    .frame(10L, SHARED_NAME_ID, 0L, 0L)
                    .heapDumpSegment(HprofTestDumpBuilder.classDump(200L, 0L, new long[] { SHARED_NAME_ID }, new long[0]))
                    .heapDumpEnd();

            assertThat(prescanAll(dump).identifierKinds)
                    .containsEntry(SHARED_NAME_ID, AnonymizerRecordProcessor.IdentifierKind.VARIABLE_NAME);
        }
    }
}