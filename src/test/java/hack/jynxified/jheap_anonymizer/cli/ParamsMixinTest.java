package hack.jynxified.jheap_anonymizer.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import hack.jynxified.jheap_anonymizer.app.AnonymizationLevel;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.ParameterException;

@ExtendWith(MockitoExtension.class)
class ParamsMixinTest {

    @Mock
    private CommandSpec mixeeMock;

    @InjectMocks
    private ParamsMixin paramsMixin;

    @Nested
    class GetterAndSetterTests {

        @Test
        void shouldSetAndGetDestinationPathSuccessfully() {
        	final Path expectedPath = Paths.get("/tmp/output");

            paramsMixin.setDestinationPath(expectedPath);

            assertThat(paramsMixin.getDestinationPath())
                    .isNotNull()
                    .isEqualTo(expectedPath);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenSettingNullDestinationPath() {
            assertThatThrownBy(() -> paramsMixin.setDestinationPath(null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("destinationPath is null");
        }

        @Test
        void shouldReturnNullForUninitializedDestinationPath() {
            assertThat(paramsMixin.getDestinationPath()).isNull();
        }

        @Test
        void shouldReturnNullForUninitializedHeapDumpFiles() {
            assertThat(paramsMixin.getHeapDumpFiles()).isNull();
        }

        @Test
        void shouldReturnUninitializedDefaultBooleanFlags() {
            assertThat(paramsMixin.isVerboseMode()).isFalse();
            assertThat(paramsMixin.isUltraVerboseMode()).isFalse();
        }
    }

    @Nested
    class PicocliParsingAndDefaultTests {

        private CommandLine commandLine;

        @BeforeEach
        void setUp() {
            commandLine = new CommandLine(new ParamsMixin());
        }

        @Test
        void shouldHaveDefaultValuesWhenNoOptionsProvided() {
            commandLine.parseArgs();

            final ParamsMixin parsedMixin = commandLine.getCommand();

            assertThat(parsedMixin.getAnonymizationLevel()).isEqualTo(AnonymizationLevel.STANDARD);
            assertThat(parsedMixin.isVerboseMode()).isFalse();
            assertThat(parsedMixin.isUltraVerboseMode()).isFalse();
            assertThat(parsedMixin.getDestinationPath()).isNull();
            assertThat(parsedMixin.getHeapDumpFiles()).isNull();
        }

        @Test
        void shouldParseShortOptionsCorrectly() {
            commandLine.parseArgs("-a", "EXTENDED", "-d", "/tmp/dest", "-v", "-vv", "file1.hprof", "file2.hprof");

            final ParamsMixin parsedMixin = commandLine.getCommand();

            assertThat(parsedMixin.getAnonymizationLevel()).isEqualTo(AnonymizationLevel.EXTENDED);
            assertThat(parsedMixin.getDestinationPath()).isEqualTo(Paths.get("/tmp/dest"));
            assertThat(parsedMixin.isVerboseMode()).isTrue();
            assertThat(parsedMixin.isUltraVerboseMode()).isTrue();
            assertThat(parsedMixin.getHeapDumpFiles())
                    .containsExactly(new File("file1.hprof"), new File("file2.hprof"));
        }

        @Test
        void shouldParseLongOptionsCorrectly() {
            commandLine.parseArgs(
                    "--anonymization", "MAXIMUM",
                    "--destination", "/var/data",
                    "--verbose",
                    "--ultraverbose",
                    "dump.hprof"
            );

            final ParamsMixin parsedMixin = commandLine.getCommand();

            assertThat(parsedMixin.getAnonymizationLevel()).isEqualTo(AnonymizationLevel.MAXIMUM);
            assertThat(parsedMixin.getDestinationPath()).isEqualTo(Paths.get("/var/data"));
            assertThat(parsedMixin.isVerboseMode()).isTrue();
            assertThat(parsedMixin.isUltraVerboseMode()).isTrue();
            assertThat(parsedMixin.getHeapDumpFiles())
                    .containsExactly(new File("dump.hprof"));
        }

        @Test
        @DisplayName("Compression is disabled when -c|--compress is not given")
        void shouldDisableCompressionWhenCompressOptionIsNotGiven() {
            // Given / When
            commandLine.parseArgs("dump.hprof");

            // Then
            final ParamsMixin parsedMixin = commandLine.getCommand();
            assertThat(parsedMixin.isCompressionEnabled()).isFalse();
        }

        @ParameterizedTest
        @ValueSource(strings = { "-c", "--compress" })
        @DisplayName("Compression is enabled by the short and the long form of the compress option")
        void shouldEnableCompressionWhenCompressOptionIsGiven(final String option) {
            // Given / When
            commandLine.parseArgs(option, "dump.hprof");

            // Then
            final ParamsMixin parsedMixin = commandLine.getCommand();
            assertThat(parsedMixin.isCompressionEnabled()).isTrue();
        }
    }

    /**
     * Tests of the {@code -b|--buffer-size} option: default value, accepted range and rejected values.
     */
    @Nested
    class BufferSizeOptionTests {

        private static final int BYTES_PER_MEGABYTE = 1024 * 1024;

        private CommandLine commandLine;

        /** Creates a fresh command line parser for each test. */
        @BeforeEach
        void setUp() {
            commandLine = new CommandLine(new ParamsMixin());
        }

        /** Verifies that 10 MB are used when the option is omitted. */
        @Test
        @DisplayName("Buffer size defaults to 10 MB when the option is omitted")
        void shouldUseTenMegabytesWhenBufferSizeOptionIsOmitted() {
            // Given / When
            commandLine.parseArgs("dump.hprof");

            // Then
            final ParamsMixin parsedMixin = commandLine.getCommand();
            assertThat(parsedMixin.getBufferSizeInBytes()).isEqualTo(10 * BYTES_PER_MEGABYTE);
        }

        /** Verifies that valid values, including both boundaries, are converted into bytes via short and long option. */
        @ParameterizedTest(name = "{0} {1}")
        @CsvSource({
                "-b,            1",
                "--buffer-size, 1",
                "-b,            64",
                "--buffer-size, 512",
                "-b,            2047",
                "--buffer-size, 2047"
        })
        @DisplayName("Valid buffer sizes are accepted and converted into bytes")
        void shouldConvertBufferSizeIntoBytesWhenValueIsWithinRange(final String option, final int megabytes) {
            // Given / When
            commandLine.parseArgs(option, String.valueOf(megabytes), "dump.hprof");

            // Then
            final ParamsMixin parsedMixin = commandLine.getCommand();
            assertThat(parsedMixin.getBufferSizeInBytes()).isEqualTo(megabytes * BYTES_PER_MEGABYTE);
        }

        /** Verifies that values outside the range or not being whole numbers are rejected with a helpful message. */
        @ParameterizedTest(name = "\"{0}\"")
        @ValueSource(strings = { "0", "-1", "2048", "2147483647", "2147483648", "abc", "1.5", "" })
        @DisplayName("Invalid buffer sizes are rejected")
        void shouldRejectBufferSizeWhenValueIsInvalid(final String value) {
            // Given / When / Then
            assertThatThrownBy(() -> commandLine.parseArgs("--buffer-size", value, "dump.hprof"))
                    .isInstanceOf(ParameterException.class)
                    .hasMessageContaining("'" + value + "' is not a valid buffer size")
                    .hasMessageContaining("from 1 to 2047");
        }
    }

    @Nested
    class ToStringTests {

        @Test
        void shouldReturnFormattedStringRepresentation() {
        	final Path testPath = Paths.get("/tmp/test");
        	final List<File> testFiles = List.of(new File("test.hprof"));

            paramsMixin.setDestinationPath(testPath);

            final String result = paramsMixin.toString();

            assertThat(result)
                    .startsWith("ParamsMixin [")
                    .contains("mixee=" + mixeeMock)
                    .contains("anonymizationLevel=null")
                    .contains("bufferSizeInMegabytes=0")
                    .contains("destinationPath=" + testPath)
                    .contains("verboseMode=false")
                    .contains("ultraVerboseMode=false")
                    .contains("heapDumpFiles=null")
                    .endsWith("]");
        }
    }
}