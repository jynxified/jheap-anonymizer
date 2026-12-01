package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import hack.jynxified.jheap_anonymizer.cli.OutputMixin;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;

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

            assertThat(outBuffer.toString()).contains("0 heap dump(s) processed in total.");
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
            assertThat(outBuffer.toString()).contains("1 heap dump(s) processed in total.");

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

        private static final Pattern PROGRESS_PATTERN = Pattern.compile("\u001B\\[\\?25l\\s*(-?\\d+) % \\|(=*)\\|");

        private static final String CLASS_NAME = "com/example/Secret";
        private static final String METHOD_NAME = "doWork";
        private static final String FIELD_NAME = "password";
        private static final String SIGNATURE = "()V";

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
                final int percentage = Integer.parseInt(matcher.group(1));
                assertThat(matcher.group(2)).hasSize(Math.max(percentage, 0));
                percentages.add(percentage);
            }
            return percentages;
        }

        @Test
        void shouldPrefixAnonymizedNamesAccordingToPrescanAtMaximumLevel() throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.MAXIMUM);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process heap dump file");
            assertThat(outBuffer.toString()).contains("Pre-scanning heap dump to classify identifiers...");

            final String output = new String(readSingleOutputFile(), StandardCharsets.ISO_8859_1);
            assertThat(output)
                    .contains("class_" + sha256Hex(CLASS_NAME))
                    .contains("method_" + sha256Hex(METHOD_NAME))
                    .contains("variable_" + sha256Hex(FIELD_NAME))
                    .contains(sha256Hex(SIGNATURE))
                    .doesNotContain("_" + sha256Hex(SIGNATURE))
                    .doesNotContain(CLASS_NAME, METHOD_NAME, FIELD_NAME);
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
            assertThat(errBuffer.toString()).doesNotContain("Failed to process heap dump file");

            final String output = new String(readSingleOutputFile(), StandardCharsets.ISO_8859_1);
            assertThat(output)
                    .contains("java/lang/Object", "java/lang/Class", "java/lang/ClassLoader", "[I", "[Ljava/lang/Object;")
                    .contains("[Lclass_" + sha256Hex(CLASS_NAME) + ";")
                    .doesNotContain(CLASS_NAME);
        }

        @ParameterizedTest
        @EnumSource(value = AnonymizationLevel.class, names = { "STANDARD", "EXTENDED" })
        void shouldNotPrescanAndKeepNamesBelowMaximumLevel(final AnonymizationLevel level) throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(level);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process heap dump file");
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
            assertThat(errBuffer.toString()).doesNotContain("Failed to process heap dump file");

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
            assertThat(errBuffer.toString()).doesNotContain("Failed to process heap dump file");

            // Each progress bar is completed by reactivating the cursor followed by a line break.
            final String output = outBuffer.toString();
            final String afterPrescanStart = output.substring(output.indexOf("Pre-scanning heap dump"));
            final String[] progressBars = afterPrescanStart.split("\u001B\\[\\?25h\n");
            assertThat(progressBars).hasSizeGreaterThanOrEqualTo(3); // Pre-scan, processing, remaining output

            for (final String progressBar : List.of(progressBars[0], progressBars[1])) {
                final List<Integer> percentages = progressPercentages(progressBar);
                assertThat(percentages)
                        .isNotEmpty()
                        .allSatisfy(percentage -> assertThat(percentage).isBetween(0, 100))
                        .isSorted();
                assertThat(percentages.get(percentages.size() - 1)).isEqualTo(100);
            }

            // The statistics refer to the regular pass only, i.e. the file is not counted twice.
            assertThat(output).contains(String.format("of %d byte(s) were anonymized", Files.size(inputFile)));
        }

        @Test
        void shouldThrottleProgressBarUpdatesButAlwaysShowFinalState() throws Exception {
            // The test dump has 8 top-level records. Unthrottled, each of them redraws the progress bar; throttled,
            // only the first update and the final state are drawn while the whole run takes less than a second.
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

            final long start = System.nanoTime();
            final int exitCode = app.call();
            final long elapsedSeconds = (System.nanoTime() - start) / 1_000_000_000L;

            assertThat(exitCode).isEqualTo(0);
            final List<Integer> percentages = progressPercentages();
            assertThat(percentages).hasSizeBetween(2, 2 + (int) elapsedSeconds);
            assertThat(percentages.get(percentages.size() - 1)).isEqualTo(100);
        }

        @Test
        void shouldNotShowProgressBarInVerboseMode() throws Exception {
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.isVerboseMode()).thenReturn(true);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(0);
            assertThat(errBuffer.toString()).doesNotContain("Failed to process heap dump file");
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
        void shouldReturnOneWhenHeapDumpFilesListIsNull(@TempDir final Path tempDir) throws Exception {
            when(paramsMixinMock.getDestinationPath()).thenReturn(tempDir);
            when(paramsMixinMock.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);
            when(paramsMixinMock.getHeapDumpFiles()).thenReturn(null);

            final int exitCode = app.call();

            assertThat(exitCode).isEqualTo(1);
            assertThat(errBuffer.toString()).contains("Execution has failed");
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
                    .contains("Failed to process heap dump file")
                    .contains("not a valid Java HPROF heapdump file");
        }
    }
}
