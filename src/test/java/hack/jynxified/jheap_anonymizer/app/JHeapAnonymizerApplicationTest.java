package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import hack.jynxified.jheap_anonymizer.cli.OutputMixin;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;
import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;
import net.lingala.zip4j.model.enums.AesKeyStrength;
import net.lingala.zip4j.model.enums.EncryptionMethod;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class JHeapAnonymizerApplicationTest {

    @Mock
    private OutputMixin ioMock;

    @Mock
    private ParamsMixin paramsMixinMock;

    private JHeapAnonymizerApplication app;
    private StringWriter outBuffer;
    private StringWriter errBuffer;

    @BeforeEach
    void setUp() throws Exception {
        app = new JHeapAnonymizerApplication();

        outBuffer = new StringWriter();
        errBuffer = new StringWriter();

        when(ioMock.out()).thenReturn(new PrintWriter(outBuffer, true));
        when(ioMock.err()).thenReturn(new PrintWriter(errBuffer, true));

        when(paramsMixinMock.isVerboseMode()).thenReturn(false);
        when(paramsMixinMock.isUltraVerboseMode()).thenReturn(false);
        when(paramsMixinMock.getBufferSizeInBytes()).thenReturn(1024 * 1024);

        setField(app, "io", ioMock);
        setField(app, "params", paramsMixinMock);
    }

    private static void setField(final Object target, final String fieldName, final Object value) throws Exception {
        final Field field = JHeapAnonymizerApplication.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static byte[] concat(final byte[]... parts) {
        int total = 0;
        for (final byte[] part : parts) {
            total += part.length;
        }
        final byte[] result = new byte[total];
        int pos = 0;
        for (final byte[] part : parts) {
            System.arraycopy(part, 0, result, pos, part.length);
            pos += part.length;
        }
        return result;
    }

    private static byte[] intBytes(final int value) {
        return new byte[] {
                (byte) ((value >>> 24) & 0xFF),
                (byte) ((value >>> 16) & 0xFF),
                (byte) ((value >>> 8) & 0xFF),
                (byte) (value & 0xFF)
        };
    }

    private static byte[] nullTerminatedString(final String text) {
        final byte[] textBytes = text.getBytes(StandardCharsets.UTF_8);
        final byte[] result = new byte[textBytes.length + 1];
        System.arraycopy(textBytes, 0, result, 0, textBytes.length);
        result[textBytes.length] = 0;
        return result;
    }

    private static byte[] minimalValidHprofBytes() {
        // Header only (file ID + identifier size + timestamp), no records -> immediate EOF.
        return concat(nullTerminatedString("JAVA PROFILE 1.0.2"), intBytes(4), new byte[8]);
    }

    @Nested
    class CallGoodCaseTests {

        @Test
        void shouldReturnZeroAndPrintHelpWhenShowHelpOptionIsSet() throws Exception {
            setField(app, "showHelp", true);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(outBuffer.toString())
                    .contains("Usage: jheap-anonymizer")
                    .contains("-b, --buffer-size=SIZE")
                    .contains("-c, --compress")
                    .contains(JHeapAnonymizerApplication.ZIP_PASSWORD_ENVIRONMENT_VARIABLE)
                    .contains("10 MB is used by default.")
                    .contains("Licensed under");
        }

        @Test
        void shouldReturnZeroAndCreateTempDestinationWhenNoneSpecifiedAndNoHeapDumpFilesProvided() throws Exception {
            when(paramsMixinMock.getDestinationPath()).thenReturn(null);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(Collections.emptyList());
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);

            final ArgumentCaptor<Path> pathCaptor = ArgumentCaptor.forClass(Path.class);
            verify(paramsMixinMock).setDestinationPath(pathCaptor.capture());
            final Path createdTempDir = pathCaptor.getValue();
            assertThat(createdTempDir).exists().isDirectory();
            Files.deleteIfExists(createdTempDir);

            assertThat(outBuffer.toString()).contains("0 file(s) processed in total: 0 successful, 0 failed.");
        }

        @Test
        void shouldProcessSingleEmptyHeapDumpFileSuccessfullyAndCreateAnonymizedOutputFile(@TempDir final Path tempDir) throws Exception {
            final Path destinationDir = tempDir.resolve("dest");
            Files.createDirectory(destinationDir);

            final Path inputFile = tempDir.resolve("input.hprof");
            Files.write(inputFile, minimalValidHprofBytes());

            when(paramsMixinMock.getDestinationPath()).thenReturn(destinationDir);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(inputFile.toFile()));
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(outBuffer.toString()).contains("1 file(s) processed in total: 1 successful, 0 failed.");
            verify(paramsMixinMock).getBufferSizeInBytes();

            try (var files = Files.list(destinationDir)) {
                assertThat(files)
                        .anySatisfy(path -> assertThat(path.getFileName().toString())
                                .startsWith("anonymized_")
                                .contains("_STANDARD_")
                                .endsWith("_input.hprof"));
            }
        }
    }

    /**
     * End-to-end tests of {@code processHeapDumps()} with a small but complete in-memory heap dump: the identifier
     * pre-scan (only at MAXIMUM level) and the progress bar.
     */
    @Nested
    class HeapDumpProcessingTests {

        /** Matches a plain progress line (tests do not run in a terminal), e.g. {@code " 50 % | 1.2 MB/s | ETA ..."}. */
        private static final Pattern PROGRESS_PATTERN = Pattern.compile("(?m)^\\s*(\\d+) % \\| .+/s \\| ETA ");

        private static final String CLASS_NAME = "com/example/Secret";
        private static final String METHOD_NAME = "doWork";
        private static final String FIELD_NAME = "password";
        private static final String SIGNATURE = "()V";

        /** Matches a hex-encoded HMAC-SHA256 as used for anonymized names. */
        private static final String HASH_REGEX = "[0-9a-f]{64}";

        private Path destinationDir;
        private Path inputFile;

        @BeforeEach
        void setUpDump(@TempDir final Path tempDir) throws Exception {
            destinationDir = Files.createDirectory(tempDir.resolve("dest"));
            inputFile = tempDir.resolve("input.hprof");

            final long classId = 100L;
            final byte[] dump = new HprofTestDumpBuilder()
                    .utf8(1L, CLASS_NAME)
                    .utf8(2L, METHOD_NAME)
                    .utf8(3L, SIGNATURE)
                    .utf8(4L, FIELD_NAME)
                    .loadClass(1, classId, 1L)
                    .frame(10L, 2L, 3L, 0L)
                    .heapDumpSegment(
                            HprofTestDumpBuilder.gcRootUnknown(200L),
                            HprofTestDumpBuilder.classDump(classId, 0L, new long[0], new long[] { 4L }),
                            HprofTestDumpBuilder.instanceDump(200L, classId, 4711),
                            HprofTestDumpBuilder.intArrayDump(300L, 1, 2, 3),
                            HprofTestDumpBuilder.objectArrayDump(400L, 401L, 200L))
                    .heapDumpEnd()
                    .build();
            Files.write(inputFile, dump);

            when(paramsMixinMock.getDestinationPath()).thenReturn(destinationDir);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(inputFile.toFile()));
        }

        private byte[] readSingleOutputFile() throws Exception {
            try (var files = Files.list(destinationDir)) {
                final List<Path> outputFiles = files.toList();
                assertThat(outputFiles).hasSize(1);
                return Files.readAllBytes(outputFiles.get(0));
            }
        }

        private static String sha256Hex(final String text) throws Exception {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        }

        private List<Integer> progressPercentages() {
            return progressPercentages(outBuffer.toString());
        }

        private List<Integer> progressPercentages(final String text) {
            final List<Integer> percentages = new ArrayList<>();
            final Matcher matcher = PROGRESS_PATTERN.matcher(text);
            while (matcher.find()) {
                percentages.add(Integer.parseInt(matcher.group(1)));
            }
            return percentages;
        }

        @Test
        void shouldPrefixAnonymizedNamesAccordingToPrescanAtMaximumLevel() throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");
            assertThat(outBuffer.toString()).contains("Pre-scanning to classify identifiers...");

            final String output = new String(readSingleOutputFile(), StandardCharsets.ISO_8859_1);
            assertThat(output)
                    .containsPattern("class_" + HASH_REGEX)
                    .containsPattern("method_" + HASH_REGEX)
                    .containsPattern("variable_" + HASH_REGEX)
                    // The signature is hashed without prefix, since its ID is never classified.
                    .containsPattern("(?<![_0-9a-f])" + HASH_REGEX)
                    .doesNotContain(CLASS_NAME, METHOD_NAME, FIELD_NAME, SIGNATURE)
                    // Names must not be recoverable by comparing them with the unkeyed SHA-256 of guessed names.
                    .doesNotContain(sha256Hex(CLASS_NAME), sha256Hex(METHOD_NAME), sha256Hex(FIELD_NAME),
                            sha256Hex(SIGNATURE));
        }

        /** Verifies that every heap dump file is anonymized with its own secret key. */
        @Test
        @DisplayName("Same class name in two files is anonymized differently at MAXIMUM level")
        void shouldAnonymizeSameNameDifferentlyWhenTwoFilesAreProcessed() throws Exception {
            // Given
            final Path secondInputFile = inputFile.resolveSibling("input2.hprof");
            Files.copy(inputFile, secondInputFile);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(inputFile.toFile(), secondInputFile.toFile()));
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");
            final List<String> anonymizedClassNames = new ArrayList<>();
            try (Stream<Path> files = Files.list(destinationDir)) {
                for (final Path outputFile : files.toList()) {
                    final Matcher matcher = Pattern.compile("class_" + HASH_REGEX)
                            .matcher(new String(Files.readAllBytes(outputFile), StandardCharsets.ISO_8859_1));
                    assertThat(matcher.find()).isTrue();
                    anonymizedClassNames.add(matcher.group());
                }
            }
            assertThat(anonymizedClassNames).hasSize(2).doesNotHaveDuplicates();
        }

        @Test
        void shouldKeepJdkClassNamesAndArrayStructureAtMaximumLevel() throws Exception {
            // Names that Memory Analyzer (MAT) needs to build an identical object model.
            final byte[] dump = new HprofTestDumpBuilder()
                    .utf8(1L, "java/lang/Object")
                    .utf8(2L, "java/lang/Class")
                    .utf8(3L, "java/lang/ClassLoader")
                    .utf8(4L, "[I")
                    .utf8(5L, "[Ljava/lang/Object;")
                    .utf8(6L, CLASS_NAME)
                    .utf8(7L, "[L" + CLASS_NAME + ";")
                    .loadClass(1, 101L, 1L)
                    .loadClass(2, 102L, 2L)
                    .loadClass(3, 103L, 3L)
                    .loadClass(4, 104L, 4L)
                    .loadClass(5, 105L, 5L)
                    .loadClass(6, 106L, 6L)
                    .loadClass(7, 107L, 7L)
                    .build();
            Files.write(inputFile, dump);
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");

            final String output = new String(readSingleOutputFile(), StandardCharsets.ISO_8859_1);
            assertThat(output)
                    .contains("java/lang/Object", "java/lang/Class", "java/lang/ClassLoader", "[I", "[Ljava/lang/Object;")
                    .containsPattern("\\[Lclass_" + HASH_REGEX + ";")
                    .doesNotContain(CLASS_NAME, sha256Hex(CLASS_NAME));

            // The array element class name must be anonymized exactly like the class itself.
            final Matcher classMatcher = Pattern.compile("(?<!\\[L)class_(" + HASH_REGEX + ")").matcher(output);
            assertThat(classMatcher.find()).isTrue();
            assertThat(output).contains("[Lclass_" + classMatcher.group(1) + ";");
        }

        /**
         * Returns the single file in the destination directory.
         *
         * @return The only output file.
         */
        private Path singleOutputFile() throws Exception {
            try (Stream<Path> files = Files.list(destinationDir)) {
                final List<Path> outputFiles = files.toList();
                assertThat(outputFiles).hasSize(1);
                return outputFiles.get(0);
            }
        }

        /**
         * Reads the single entry of the given ZIP file.
         *
         * @param zipPath The ZIP file.
         * @param password The password, or {@code null} if the ZIP file is not encrypted.
         * @return The header of the single entry and its content.
         */
        private Map.Entry<FileHeader, byte[]> readSingleZipEntry(final Path zipPath, final char[] password) throws Exception {
            try (ZipFile zip = new ZipFile(zipPath.toFile(), password)) {
                final List<FileHeader> headers = zip.getFileHeaders();
                assertThat(headers).hasSize(1);
                try (InputStream in = zip.getInputStream(headers.get(0))) {
                    return Map.entry(headers.get(0), in.readAllBytes());
                }
            }
        }

        @ParameterizedTest
        @NullAndEmptySource
        @DisplayName("Writes an unencrypted ZIP file when compression is enabled and the password variable is unset or empty")
        void shouldWriteUnencryptedZipFileWhenCompressionIsEnabledAndPasswordIsMissing(final String password) throws Exception {
            // Given
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.isCompressionEnabled()).thenReturn(true);
            app.environment = name -> password;

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(outBuffer.toString()).contains("Compression         : ZIP (not encrypted)");
            final Path zipPath = singleOutputFile();
            assertThat(zipPath.getFileName().toString()).startsWith("anonymized_").endsWith("_STANDARD_input.hprof.zip");

            final Map.Entry<FileHeader, byte[]> entry = readSingleZipEntry(zipPath, null);
            assertThat(entry.getKey().isEncrypted()).isFalse();
            assertThat(entry.getKey().getFileName()).isEqualTo(zipPath.getFileName().toString().replaceFirst("\\.zip$", ""));
            assertThat(new String(entry.getValue(), StandardCharsets.ISO_8859_1)).startsWith("JAVA PROFILE").contains(CLASS_NAME);
        }

        @Test
        @DisplayName("Writes an AES-256 encrypted ZIP file when compression is enabled and the password variable is set")
        void shouldWriteEncryptedZipFileWhenCompressionIsEnabledAndPasswordIsSet() throws Exception {
            // Given
            final String password = "test-password";
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.isCompressionEnabled()).thenReturn(true);
            app.environment = name -> JHeapAnonymizerApplication.ZIP_PASSWORD_ENVIRONMENT_VARIABLE.equals(name) ? password : null;

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(outBuffer.toString()).contains("Compression         : ZIP (AES-256 encrypted)").doesNotContain(password);
            final Map.Entry<FileHeader, byte[]> entry = readSingleZipEntry(singleOutputFile(), password.toCharArray());
            assertThat(entry.getKey().isEncrypted()).isTrue();
            assertThat(entry.getKey().getEncryptionMethod()).isEqualTo(EncryptionMethod.AES);
            assertThat(entry.getKey().getAesExtraDataRecord().getAesKeyStrength()).isEqualTo(AesKeyStrength.KEY_STRENGTH_256);
            assertThat(new String(entry.getValue(), StandardCharsets.ISO_8859_1)).startsWith("JAVA PROFILE");
        }

        @Test
        @DisplayName("Ignores the password variable and writes a plain HPROF file when compression is disabled")
        void shouldWritePlainHprofFileWhenCompressionIsDisabledAndPasswordIsSet() throws Exception {
            // Given
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.isCompressionEnabled()).thenReturn(false);
            app.environment = name -> "test-password";

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(outBuffer.toString()).contains("Compression         : none");
            assertThat(singleOutputFile().getFileName().toString()).endsWith("_input.hprof");
            assertThat(new String(readSingleOutputFile(), StandardCharsets.ISO_8859_1)).startsWith("JAVA PROFILE");
        }

        @Test
        @DisplayName("Anonymizes names inside the ZIP file at MAXIMUM level, including the pre-scan pass")
        void shouldAnonymizeNamesInsideZipFileAtMaximumLevel() throws Exception {
            // Given
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);
            when(paramsMixinMock.isCompressionEnabled()).thenReturn(true);
            app.environment = name -> null;

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");
            final String content = new String(readSingleZipEntry(singleOutputFile(), null).getValue(), StandardCharsets.ISO_8859_1);
            assertThat(content).containsPattern("class_" + HASH_REGEX).doesNotContain(CLASS_NAME);
        }

        @ParameterizedTest
        @EnumSource(value = AnonymizationLevel.class, names = { "STANDARD", "EXTENDED" })
        void shouldNotPrescanAndKeepNamesBelowMaximumLevel(final AnonymizationLevel level) throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(level);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");
            assertThat(outBuffer.toString()).doesNotContain("Pre-scanning");

            final String output = new String(readSingleOutputFile(), StandardCharsets.ISO_8859_1);
            assertThat(output)
                    .contains(CLASS_NAME, METHOD_NAME, FIELD_NAME)
                    .doesNotContain("class_", "method_", "variable_");
        }

        @Test
        void shouldShowMonotonicProgressBetweenZeroAndHundredPercentWithoutFailing() throws Exception {
            // Regression test: with swapped arguments (file size / bytes read), the percentage overflowed the byte
            // range, became negative and "=".repeat() threw an IllegalArgumentException.
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");

            final List<Integer> percentages = progressPercentages();
            assertThat(percentages)
                    .isNotEmpty()
                    .allSatisfy(percentage -> assertThat(percentage).isBetween(0, 100))
                    .isSorted();
            // The last record (HPROF_HEAP_DUMP_END) has an empty body, so the whole file has been read at that point.
            assertThat(percentages.get(percentages.size() - 1)).isEqualTo(100);
        }

        @Test
        void shouldShowSeparateCompleteProgressBarsForPrescanAndProcessingAtMaximumLevel() throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");

            // The pre-scan progress is printed between the two phase headlines, the processing progress afterwards.
            final String output = outBuffer.toString();
            final int prescanStart = output.indexOf("Pre-scanning to classify");
            final int processingStart = output.indexOf("Anonymizing...");
            final int processingEnd = output.indexOf("Finished processing heap dump file");
            assertThat(prescanStart).isNotNegative().isLessThan(processingStart);
            assertThat(processingStart).isLessThan(processingEnd);

            for (final String progressOutput : List.of(
                    output.substring(prescanStart, processingStart),
                    output.substring(processingStart, processingEnd))) {
                final List<Integer> percentages = progressPercentages(progressOutput);
                assertThat(percentages)
                        .isNotEmpty()
                        .allSatisfy(percentage -> assertThat(percentage).isBetween(0, 100))
                        .isSorted();
                assertThat(percentages.get(percentages.size() - 1)).isEqualTo(100);
            }

            // The statistics refer to the regular pass only, i.e. the file is not counted twice.
            assertThat(output).contains(String.format("of %d byte(s) were anonymized", Files.size(inputFile)));
        }

        /**
         * Without a terminal, the progress is printed as plain lines in 10 % steps, each step at most once.
         */
        @Test
        @DisplayName("Prints each 10 % step at most once when output is not a terminal")
        void shouldPrintEachTenPercentStepAtMostOnceWhenOutputIsNotATerminal() throws Exception {
            // Given
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            final List<Integer> percentages = progressPercentages();
            assertThat(percentages)
                    .doesNotHaveDuplicates()
                    .allSatisfy(percentage -> assertThat(percentage % 10).isZero())
                    .last().isEqualTo(100);
        }

        /**
         * Redirected output (files, pipes) must not be cluttered with carriage returns or ANSI escape sequences.
         */
        @Test
        @DisplayName("Writes no escape sequences or carriage returns when output is not a terminal")
        void shouldWriteNoEscapeSequencesWhenOutputIsNotATerminal() throws Exception {
            // Given
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(outBuffer.toString()).doesNotContain("\u001B", "\r");
        }

        @Test
        void shouldNotShowProgressBarInVerboseMode() throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.isVerboseMode()).thenReturn(true);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process file");
            assertThat(progressPercentages()).isEmpty();
        }

        @Test
        void shouldPrintInputFileSizeWithUnit() throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            app.call();

            assertThat(outBuffer.toString())
                    .contains("Input file size     : " + JHeapAnonymizerApplication.formatFileSize(Files.size(inputFile)));
        }

        @Test
        void shouldPrintProcessingDurationAsHoursMinutesSecondsMillis() throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            app.call();

            assertThat(outBuffer.toString())
                    .containsPattern("Finished processing heap dump file after \\d{2,}:\\d{2}:\\d{2}\\.\\d{3}\\.");
        }
    }

    /**
     * Tests for {@link JHeapAnonymizerApplication#formatFileSize(long)}.
     */
    @Nested
    class FormatFileSizeTests {

        @ParameterizedTest
        @CsvSource(delimiter = '|', value = {
                "0          | 0 byte(s)",
                "1023       | 1023 byte(s)",
                "1024       | 1024 byte(s) (1.00 KB)",
                "1536       | 1536 byte(s) (1.50 KB)",
                "1048575    | 1048575 byte(s) (1024.00 KB)",
                "1048576    | 1048576 byte(s) (1.00 MB)",
                "10485760   | 10485760 byte(s) (10.00 MB)",
                "1073741824 | 1073741824 byte(s) (1.00 GB)",
                "4294967296 | 4294967296 byte(s) (4.00 GB)",
                "2199023255552 | 2199023255552 byte(s) (2048.00 GB)"
        })
        void shouldShowBytesAndLargestFittingUnit(final long sizeInBytes, final String expected) {
            assertThat(JHeapAnonymizerApplication.formatFileSize(sizeInBytes)).isEqualTo(expected);
        }
    }

    /**
     * Tests for {@link JHeapAnonymizerApplication#formatDuration(long)}.
     */
    @Nested
    class FormatDurationTests {

        @ParameterizedTest
        @CsvSource(delimiter = '|', value = {
                "0         | 00:00:00.000",
                "7         | 00:00:00.007",
                "999       | 00:00:00.999",
                "1000      | 00:00:01.000",
                "59999     | 00:00:59.999",
                "60000     | 00:01:00.000",
                "3599999   | 00:59:59.999",
                "3723045   | 01:02:03.045",
                "90000000  | 25:00:00.000",
                "360000000 | 100:00:00.000"
        })
        void shouldFormatAsHoursMinutesSecondsMillis(final long durationInMillis, final String expected) {
            assertThat(JHeapAnonymizerApplication.formatDuration(durationInMillis)).isEqualTo(expected);
        }
    }

    @Nested
    class CallBadCaseTests {

        @Test
        void shouldReturnOneWhenDestinationPathPointsToExistingFileInsteadOfDirectory(@TempDir final Path tempDir) throws Exception {
            final Path destinationFile = tempDir.resolve("not-a-directory.txt");
            Files.writeString(destinationFile, "I am a file, not a directory");

            when(paramsMixinMock.getDestinationPath()).thenReturn(destinationFile);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(1);
            assertThat(errBuffer.toString())
                    .contains("Execution has failed")
                    .contains("points to a file");
        }

        @Test
        void shouldReturnZeroWhenHeapDumpFilesListIsNull(@TempDir final Path tempDir) throws Exception {
            when(paramsMixinMock.getDestinationPath()).thenReturn(tempDir);
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(null);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Execution has failed");
        }

        @Test
        void shouldReturnOneWhenAnonymizationLevelIsNull(@TempDir final Path tempDir) throws Exception {
            when(paramsMixinMock.getDestinationPath()).thenReturn(tempDir);
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(null);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(new File("dummy.hprof")));

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(1);
            assertThat(errBuffer.toString()).contains("Execution has failed");
        }

        @Test
        void shouldContinueGracefullyAndReturnZeroWhenHeapDumpFileIsNotValidHprofFormat(@TempDir final Path tempDir) throws Exception {
            final Path invalidFile = tempDir.resolve("invalid.hprof");
            Files.write(invalidFile, nullTerminatedString("NOT A VALID HPROF FILE"));

            when(paramsMixinMock.getDestinationPath()).thenReturn(tempDir);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(invalidFile.toFile()));
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString())
                    .contains("Failed to process file")
                    .contains("not a valid Java HPROF heap dump file");
        }

        @Test
        @DisplayName("Deletes the already created destination file when processing fails after the header")
        void shouldDeleteDestinationFileWhenProcessingFailsAfterOutputFileWasCreated(@TempDir final Path tempDir) throws Exception {
            // Given
            final Path destinationDir = Files.createDirectory(tempDir.resolve("dest"));
            final Path corruptFile = tempDir.resolve("corrupt.hprof");
            Files.write(corruptFile, concat(minimalValidHprofBytes(), new byte[] { (byte) 0x7F }));

            when(paramsMixinMock.getDestinationPath()).thenReturn(destinationDir);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(corruptFile.toFile()));
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(destinationDir).isEmptyDirectory();
            assertThat(errBuffer.toString())
                    .contains("Failed to process file")
                    .contains("Deleted incomplete destination file")
                    .contains("_corrupt.hprof");
            assertThat(outBuffer.toString()).contains("1 file(s) processed in total: 0 successful, 1 failed.");
        }

        @Test
        @DisplayName("Deletes the already created ZIP file when processing fails with compression enabled")
        void shouldDeleteZipFileWhenProcessingFailsWithCompressionEnabled(@TempDir final Path tempDir) throws Exception {
            // Given
            final Path destinationDir = Files.createDirectory(tempDir.resolve("dest"));
            final Path corruptFile = tempDir.resolve("corrupt.hprof");
            Files.write(corruptFile, concat(minimalValidHprofBytes(), new byte[] { (byte) 0x7F }));

            when(paramsMixinMock.getDestinationPath()).thenReturn(destinationDir);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(corruptFile.toFile()));
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.isCompressionEnabled()).thenReturn(true);
            app.environment = name -> "test-password";

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(destinationDir).isEmptyDirectory();
            assertThat(errBuffer.toString())
                    .contains("Deleted incomplete destination file")
                    .contains("_corrupt.hprof.zip");
        }

        @Test
        @DisplayName("Reports no deletion when processing fails before the destination file was created")
        void shouldNotReportDeletionWhenProcessingFailsBeforeOutputFileWasCreated(@TempDir final Path tempDir) throws Exception {
            // Given
            final Path destinationDir = Files.createDirectory(tempDir.resolve("dest"));
            final Path invalidFile = tempDir.resolve("invalid.hprof");
            Files.write(invalidFile, nullTerminatedString("NOT A VALID HPROF FILE"));

            when(paramsMixinMock.getDestinationPath()).thenReturn(destinationDir);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(invalidFile.toFile()));
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            assertThat(destinationDir).isEmptyDirectory();
            assertThat(errBuffer.toString())
                    .contains("Failed to process file")
                    .doesNotContain("Deleted incomplete destination file");
        }

        @Test
        @DisplayName("Keeps the destination file of a successful heap dump when another heap dump fails")
        void shouldKeepOnlySuccessfulDestinationFileWhenOneOfTwoFilesFails(@TempDir final Path tempDir) throws Exception {
            // Given
            final Path destinationDir = Files.createDirectory(tempDir.resolve("dest"));
            final Path corruptFile = tempDir.resolve("corrupt.hprof");
            Files.write(corruptFile, concat(minimalValidHprofBytes(), new byte[] { (byte) 0x7F }));
            final Path validFile = tempDir.resolve("valid.hprof");
            Files.write(validFile, minimalValidHprofBytes());

            when(paramsMixinMock.getDestinationPath()).thenReturn(destinationDir);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(List.of(corruptFile.toFile(), validFile.toFile()));
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            // When
            final int exitCode = app.call();

            // Then
            assertThat(exitCode).isEqualTo(0);
            try (Stream<Path> files = Files.list(destinationDir)) {
                assertThat(files)
                        .singleElement()
                        .satisfies(path -> assertThat(path.getFileName().toString()).endsWith("_valid.hprof"));
            }
            assertThat(outBuffer.toString()).contains("2 file(s) processed in total: 1 successful, 1 failed.");
        }
    }
}
