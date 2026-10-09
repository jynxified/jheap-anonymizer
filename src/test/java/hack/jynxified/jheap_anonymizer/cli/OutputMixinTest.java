package hack.jynxified.jheap_anonymizer.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.PrintWriter;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;

@ExtendWith(MockitoExtension.class)
class OutputMixinTest {

    @Mock
    private CommandSpec mixeeMock;

    @Mock
    private CommandLine commandLineMock;

    @Mock
    private PrintWriter printWriterMock;

    @InjectMocks
    private OutputMixin outputMixin;

    @Nested
    class OutMethodTests {

        @Test
        void shouldReturnOutPrintWriterFromCommandLine() {
            when(mixeeMock.commandLine()).thenReturn(commandLineMock);
            when(commandLineMock.getOut()).thenReturn(printWriterMock);

            final PrintWriter result = outputMixin.out();

            assertThat(result)
                    .isNotNull()
                    .isSameAs(printWriterMock);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenMixeeIsNull() {
            outputMixin.mixee = null;

            assertThatThrownBy(() -> outputMixin.out())
                    .isInstanceOf(NullPointerException.class);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenCommandLineIsNull() {
            when(mixeeMock.commandLine()).thenReturn(null);

            assertThatThrownBy(() -> outputMixin.out())
                    .isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class ErrMethodTests {

        @Test
        void shouldReturnErrPrintWriterFromCommandLine() {
            when(mixeeMock.commandLine()).thenReturn(commandLineMock);
            when(commandLineMock.getErr()).thenReturn(printWriterMock);

            final PrintWriter result = outputMixin.err();

            assertThat(result)
                    .isNotNull()
                    .isSameAs(printWriterMock);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenMixeeIsNull() {
            outputMixin.mixee = null;

            assertThatThrownBy(() -> outputMixin.err())
                    .isInstanceOf(NullPointerException.class);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenCommandLineIsNull() {
            when(mixeeMock.commandLine()).thenReturn(null);

            assertThatThrownBy(() -> outputMixin.err())
                    .isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class IsolationTests {

        @Test
        void shouldNotInteractWithErrWhenCallingOut() {
            when(mixeeMock.commandLine()).thenReturn(commandLineMock);
            when(commandLineMock.getOut()).thenReturn(printWriterMock);

            outputMixin.out();

            verifyNoInteractions(printWriterMock);
        }
    }
}