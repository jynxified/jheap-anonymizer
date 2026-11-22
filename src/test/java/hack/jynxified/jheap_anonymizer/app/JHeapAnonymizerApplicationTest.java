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
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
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
