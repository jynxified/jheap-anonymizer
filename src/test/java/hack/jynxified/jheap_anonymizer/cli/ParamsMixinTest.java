package hack.jynxified.jheap_anonymizer.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import hack.jynxified.jheap_anonymizer.app.AnonymizationLevel;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;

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
                    .contains("destinationPath=" + testPath)
                    .contains("verboseMode=false")
                    .contains("ultraVerboseMode=false")
                    .contains("heapDumpFiles=null")
                    .endsWith("]");
        }
    }
}