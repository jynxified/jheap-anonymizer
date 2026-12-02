package hack.jynxified.jheap_anonymizer.cli;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@link TerminalDetector}.
 */
class TerminalDetectorTest {

    /**
     * Without a console (e.g. output redirected on JDK 21 or older), no terminal is attached.
     */
    @Test
    @DisplayName("Reports no terminal when there is no console")
    void shouldReportNoTerminalWhenConsoleIsNull() {
        // Given / When
        final boolean terminal = TerminalDetector.isTerminal(null);

        // Then
        assertThat(terminal).isFalse();
    }

    /**
     * The test JVM is forked by the build tool with redirected standard streams, so no terminal is attached.
     */
    @Test
    @DisplayName("Reports no interactive terminal when standard streams are redirected")
    void shouldReportNoInteractiveTerminalWhenStreamsAreRedirected() {
        // Given / When
        final boolean interactive = TerminalDetector.isInteractiveTerminal();

        // Then
        assertThat(interactive).isFalse();
    }
}
