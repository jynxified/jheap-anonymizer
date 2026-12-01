package hack.jynxified.jheap_anonymizer.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import java.io.PrintWriter;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class LoggerTest {

    @Mock
    private PrintWriter outMock;

    @Mock
    private PrintWriter errMock;

    @Nested
    class ConstructorTests {

        @Test
        void shouldThrowNullPointerExceptionWhenOutIsNull() {
            assertThatThrownBy(() -> new Logger(null, errMock, false, false))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("out is null");
        }

        @Test
        void shouldThrowNullPointerExceptionWhenErrIsNull() {
            assertThatThrownBy(() -> new Logger(outMock, null, false, false))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("err is null");
        }

        @Test
        void shouldInitializeLoggerWhenValidArgumentsProvided() {
        	final Logger logger = new Logger(outMock, errMock, true, false);

            assertThat(logger.isVerboseMode()).isTrue();
            assertThat(logger.isUltraVerboseMode()).isFalse();
        }
    }

    @Nested
    class StatusTests {

        @Test
        void shouldPrintFormattedStatusMessageToOut() {
        	final Logger logger = new Logger(outMock, errMock, false, false);

            logger.status("Processing %s task with ID %d", "background", 42);

            verify(outMock).print("Processing background task with ID 42");
            verifyNoInteractions(errMock);
        }

        @Test
        void shouldFlushStatusMessageImmediately() {
            // Regression test: PrintWriter auto-flush does not apply to print(), so a throttled progress bar stayed
            // in the buffer and did not show up until the end of processing.
            final Logger logger = new Logger(outMock, errMock, false, false);

            logger.status(" 42 %% |%s|\r", "==");

            final InOrder inOrder = inOrder(outMock);
            inOrder.verify(outMock).print(" 42 % |==|\r");
            inOrder.verify(outMock).flush();
        }
    }

    @Nested
    class InfoTests {

        @Test
        void shouldPrintFormattedInfoMessageToOut() {
        	final Logger logger = new Logger(outMock, errMock, false, false);

            logger.info("Application starting in %s mode", "production");

            verify(outMock).println("Application starting in production mode");
            verifyNoInteractions(errMock);
        }

        @Test
        void shouldPrintEmptyLineToOutWhenInfoCalledWithoutArgs() {
        	final Logger logger = new Logger(outMock, errMock, false, false);

            logger.info();

            verify(outMock).println();
            verifyNoInteractions(errMock);
        }
    }

    @Nested
    class ErrorTests {

        @Test
        void shouldPrintFormattedErrorMessageToErr() {
        	final Logger logger = new Logger(outMock, errMock, false, false);

            logger.error("Failed to connect to host %s on port %d", "localhost", 8080);

            verify(errMock).println("Failed to connect to host localhost on port 8080");
            verifyNoInteractions(outMock);
        }

        @Test
        void shouldPrintEmptyLineToErrWhenErrorCalledWithoutArgs() {
        	final Logger logger = new Logger(outMock, errMock, false, false);

            logger.error();

            verify(errMock).println();
            verifyNoInteractions(outMock);
        }
    }

    @Nested
    class DebugTests {

        @ParameterizedTest(name = "verbose={0}, ultraVerbose={1} -> expected logged={2}")
        @CsvSource({
                "false, false, false",
                "true,  false, true",
                "false, true,  true",
                "true,  true,  true"
        })
        void shouldLogDebugMessageDependingOnVerboseMode(final boolean isVerbose, final boolean isUltraVerbose, final boolean shouldLog) {
        	final Logger logger = new Logger(outMock, errMock, isVerbose, isUltraVerbose);

            logger.debug("Cache key: %s, hits: %d", "session_123", 5);

            if (shouldLog) {
                verify(outMock).println("Cache key: session_123, hits: 5");
            } else {
                verifyNoInteractions(outMock);
            }
            verifyNoInteractions(errMock);
        }

        @ParameterizedTest(name = "verbose={0}, ultraVerbose={1} -> expected logged={2}")
        @CsvSource({
                "false, false, false",
                "true,  false, true",
                "false, true,  true",
                "true,  true,  true"
        })
        void shouldLogEmptyDebugLineDependingOnVerboseMode(final boolean isVerbose, final boolean isUltraVerbose, final boolean shouldLog) {
        	final Logger logger = new Logger(outMock, errMock, isVerbose, isUltraVerbose);

            logger.debug();

            if (shouldLog) {
                verify(outMock).println();
            } else {
                verifyNoInteractions(outMock);
            }
            verifyNoInteractions(errMock);
        }
    }

    @Nested
    class TraceTests {

        @ParameterizedTest(name = "verbose={0}, ultraVerbose={1} -> expected logged={2}")
        @CsvSource({
                "false, false, false",
                "true,  false, false",
                "false, true,  true",
                "true,  true,  true"
        })
        void shouldLogTraceMessageOnlyWhenUltraVerboseModeIsActive(final boolean isVerbose, final boolean isUltraVerbose, final boolean shouldLog) {
        	final Logger logger = new Logger(outMock, errMock, isVerbose, isUltraVerbose);

            logger.trace("Executing method %s with depth %d", "findUser", 3);

            if (shouldLog) {
                verify(outMock).println("Executing method findUser with depth 3");
            } else {
                verifyNoInteractions(outMock);
            }
            verifyNoInteractions(errMock);
        }

        @ParameterizedTest(name = "verbose={0}, ultraVerbose={1} -> expected logged={2}")
        @CsvSource({
                "false, false, false",
                "true,  false, false",
                "false, true,  true",
                "true,  true,  true"
        })
        void shouldLogEmptyTraceLineOnlyWhenUltraVerboseModeIsActive(final boolean isVerbose, final boolean isUltraVerbose, final boolean shouldLog) {
        	final Logger logger = new Logger(outMock, errMock, isVerbose, isUltraVerbose);

            logger.trace();

            if (shouldLog) {
                verify(outMock).println();
            } else {
                verifyNoInteractions(outMock);
            }
            verifyNoInteractions(errMock);
        }
    }

    @Nested
    class GetterTests {

        @Test
        void shouldReturnConfiguredModes() {
        	final Logger verboseLogger = new Logger(outMock, errMock, true, false);
        	final Logger ultraVerboseLogger = new Logger(outMock, errMock, false, true);

            assertThat(verboseLogger.isVerboseMode()).isTrue();
            assertThat(verboseLogger.isUltraVerboseMode()).isFalse();

            assertThat(ultraVerboseLogger.isVerboseMode()).isFalse();
            assertThat(ultraVerboseLogger.isUltraVerboseMode()).isTrue();
        }
    }
}
