package hack.jynxified.jheap_anonymizer.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests for {@link ProgressBar}: mode selection, rendering in all modes, throughput and ETA, redraw throttling,
 * cursor handling and input validation.
 */
class ProgressBarTest {

    /** One second in nanoseconds. */
    private static final long ONE_SECOND_NANOS = 1_000_000_000L;

    /** One mebibyte in bytes. */
    private static final long MIB = 1024L * 1024L;

    /** Matches the bar part of an interactive line and captures the filled and the empty part. */
    private static final Pattern BAR_PATTERN = Pattern.compile("\\|(=*)( *)\\|");

    /** Matches a plain progress line and captures its percentage. */
    private static final Pattern PLAIN_LINE_PATTERN = Pattern.compile("(?m)^\\s*(\\d+) % \\| ");

    /** Receives everything the logger writes to standard output. */
    private StringWriter outBuffer;

    /** Logger writing into {@link #outBuffer}. */
    private Logger logger;

    /** Fake clock in nanoseconds, controlled by the tests. */
    private AtomicLong clock;

    /**
     * Creates a fresh logger and clock for each test.
     */
    @BeforeEach
    void setUp() {
        outBuffer = new StringWriter();
        logger = new Logger(new PrintWriter(outBuffer, true), new PrintWriter(new StringWriter(), true), false, false);
        clock = new AtomicLong(0L);
    }

    /**
     * Resets the global cursor state, so that a failing test cannot influence subsequent tests.
     */
    @AfterEach
    void resetCursorState() {
        ProgressBar.restoreCursorIfHidden(new PrintStream(OutputStream.nullOutputStream()));
    }

    /**
     * Creates a progress bar that uses the fake clock.
     *
     * @param totalBytes The total number of bytes.
     * @param mode The output mode.
     * @return The new progress bar.
     */
    private ProgressBar createProgressBar(final long totalBytes, final ProgressBar.Mode mode) {
        return new ProgressBar(logger, totalBytes, mode, clock::get);
    }

    /**
     * Counts the non-overlapping occurrences of a text within the logger output.
     *
     * @param text The text to count.
     * @return The number of occurrences.
     */
    private int countInOutput(final String text) {
        final String output = outBuffer.toString();
        int count = 0;
        int index = output.indexOf(text);
        while (index >= 0) {
            count++;
            index = output.indexOf(text, index + text.length());
        }
        return count;
    }

    /**
     * Returns the percentages of all plain progress lines in the logger output.
     *
     * @return The percentages in output order.
     */
    private List<Integer> plainPercentages() {
        final List<Integer> percentages = new ArrayList<>();
        final Matcher matcher = PLAIN_LINE_PATTERN.matcher(outBuffer.toString());
        while (matcher.find()) {
            percentages.add(Integer.parseInt(matcher.group(1)));
        }
        return percentages;
    }

    /**
     * Returns the most recently drawn interactive line without escape sequences.
     *
     * @return The visible text of the last line.
     */
    private String lastInteractiveLine() {
        final String output = outBuffer.toString();
        return output.substring(output.lastIndexOf(ProgressBar.CLEAR_LINE) + ProgressBar.CLEAR_LINE.length());
    }

    /**
     * Tests for {@link ProgressBar.Mode#of(boolean, boolean)}.
     */
    @Nested
    class ModeSelectionTests {

        /**
         * Verbose output always silences the bar; otherwise the terminal decides between interactive and plain.
         *
         * @param verboseOutput Whether verbose output is active.
         * @param interactiveTerminal Whether a terminal is attached.
         * @param expected The expected mode.
         */
        @ParameterizedTest(name = "verbose={0}, terminal={1} -> {2}")
        @CsvSource({
                "true,  true,  SILENT",
                "true,  false, SILENT",
                "false, true,  INTERACTIVE",
                "false, false, PLAIN"
        })
        @DisplayName("Selects the mode matching verbosity and terminal")
        void shouldSelectMatchingModeWhenGivenVerbosityAndTerminal(final boolean verboseOutput,
                final boolean interactiveTerminal, final ProgressBar.Mode expected) {
            // Given / When
            final ProgressBar.Mode mode = ProgressBar.Mode.of(verboseOutput, interactiveTerminal);

            // Then
            assertThat(mode).isEqualTo(expected);
        }
    }

    /**
     * Tests for the {@link ProgressBar.Mode#INTERACTIVE} mode.
     */
    @Nested
    class InteractiveModeTests {

        /**
         * The cursor is hidden exactly once when the bar is created, not on every redraw.
         */
        @Test
        @DisplayName("Hides the cursor once when created in interactive mode")
        void shouldHideCursorOnceWhenCreated() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.INTERACTIVE)) {

                // When
                for (long bytes = 0L; bytes <= 100L; bytes++) {
                    progressBar.update(bytes);
                }

                // Then
                assertThat(outBuffer.toString()).startsWith(ProgressBar.HIDE_CURSOR);
                assertThat(countInOutput(ProgressBar.HIDE_CURSOR)).isEqualTo(1);
            }
        }

        /**
         * The filled part of the bar is proportional to the percentage, and the bar always has the same width.
         *
         * @param percent The percentage to show.
         */
        @ParameterizedTest(name = "{0} %")
        @ValueSource(ints = { 0, 1, 3, 4, 50, 99, 100 })
        @DisplayName("Draws a fixed-width bar filled proportionally to the percentage")
        void shouldDrawProportionallyFilledBarWhenPercentageIsReached(final int percent) {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.INTERACTIVE)) {

                // When
                progressBar.update(percent);

                // Then
                final Matcher matcher = BAR_PATTERN.matcher(lastInteractiveLine());
                assertThat(matcher.find()).isTrue();
                assertThat(matcher.group(1)).hasSize(percent * ProgressBar.BAR_WIDTH / 100);
                assertThat(matcher.group(1).length() + matcher.group(2).length()).isEqualTo(ProgressBar.BAR_WIDTH);
                assertThat(lastInteractiveLine()).startsWith(String.format(" %3d %% |", percent));
            }
        }

        /**
         * Even with a large ETA, the line fits into a standard terminal with 80 columns, so it never wraps.
         */
        @Test
        @DisplayName("Keeps the line within 80 columns when the ETA is very long")
        void shouldFitIntoEightyColumnsWhenEtaIsVeryLong() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(Long.MAX_VALUE / 100L, ProgressBar.Mode.INTERACTIVE)) {
                clock.set(ONE_SECOND_NANOS);

                // When
                progressBar.update(1L);

                // Then
                assertThat(lastInteractiveLine()).hasSizeLessThanOrEqualTo(80);
            }
        }

        /**
         * Updates within the same percentage do not redraw the line.
         */
        @Test
        @DisplayName("Redraws only when the percentage changes")
        void shouldRedrawOnlyWhenPercentageChanges() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(1000L, ProgressBar.Mode.INTERACTIVE)) {

                // When
                progressBar.update(0L);
                progressBar.update(5L);
                progressBar.update(9L);
                progressBar.update(10L);
                progressBar.update(19L);

                // Then
                assertThat(countInOutput(ProgressBar.CLEAR_LINE)).isEqualTo(2);
            }
        }

        /**
         * Throughput is the average since creation; the ETA is the remaining bytes divided by it, rounded up.
         */
        @Test
        @DisplayName("Shows average throughput and ETA when time has elapsed")
        void shouldShowThroughputAndEtaWhenTimeHasElapsed() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L * MIB, ProgressBar.Mode.INTERACTIVE)) {
                clock.set(2L * ONE_SECOND_NANOS);

                // When
                progressBar.update(25L * MIB);

                // Then
                assertThat(lastInteractiveLine()).endsWith("|   12.5 MB/s | ETA 00:00:06");
            }
        }

        /**
         * Without elapsed time or processed bytes, throughput and ETA cannot be computed and are shown as unknown.
         */
        @Test
        @DisplayName("Shows unknown throughput and ETA when no time has elapsed")
        void shouldShowUnknownThroughputAndEtaWhenNoTimeHasElapsed() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.INTERACTIVE)) {

                // When
                progressBar.update(50L);

                // Then
                assertThat(lastInteractiveLine())
                        .endsWith(ProgressBar.UNKNOWN_THROUGHPUT + " | ETA " + ProgressBar.UNKNOWN_ETA);
            }
        }

        /**
         * Below 1 %, an estimate would only be based on the file header and is therefore shown as unknown.
         */
        @Test
        @DisplayName("Shows unknown throughput and ETA when below one percent")
        void shouldShowUnknownThroughputAndEtaWhenBelowOnePercent() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L * MIB, ProgressBar.Mode.INTERACTIVE)) {
                clock.set(ONE_SECOND_NANOS);

                // When
                progressBar.update(MIB / 2L);

                // Then
                assertThat(lastInteractiveLine())
                        .startsWith("   0 % |")
                        .endsWith(ProgressBar.UNKNOWN_THROUGHPUT + " | ETA " + ProgressBar.UNKNOWN_ETA);
            }
        }

        /**
         * Closing shows the cursor again and terminates the line, so that following output starts on a new line.
         */
        @Test
        @DisplayName("Shows the cursor and terminates the line when closed after drawing")
        void shouldShowCursorAndTerminateLineWhenClosedAfterDrawing() {
            // Given
            final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.INTERACTIVE);
            progressBar.update(100L);

            // When
            progressBar.close();

            // Then
            assertThat(outBuffer.toString()).endsWith(ProgressBar.SHOW_CURSOR + System.lineSeparator());
        }

        /**
         * Closing a bar that has never drawn anything shows the cursor again, but does not emit an empty line.
         */
        @Test
        @DisplayName("Shows the cursor without line break when closed before drawing")
        void shouldShowCursorWithoutLineBreakWhenClosedBeforeDrawing() {
            // Given
            final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.INTERACTIVE);

            // When
            progressBar.close();

            // Then
            assertThat(outBuffer.toString()).isEqualTo(ProgressBar.HIDE_CURSOR + ProgressBar.SHOW_CURSOR);
        }

        /**
         * A second call of {@link ProgressBar#close()} does not produce any further output.
         */
        @Test
        @DisplayName("Produces no further output when closed twice")
        void shouldProduceNoFurtherOutputWhenClosedTwice() {
            // Given
            final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.INTERACTIVE);
            progressBar.update(100L);
            progressBar.close();
            final String outputAfterFirstClose = outBuffer.toString();

            // When
            progressBar.close();

            // Then
            assertThat(outBuffer.toString()).isEqualTo(outputAfterFirstClose);
        }
    }

    /**
     * Tests for the {@link ProgressBar.Mode#PLAIN} mode.
     */
    @Nested
    class PlainModeTests {

        /**
         * With continuous progress, each 10 % step from 0 to 100 is printed exactly once.
         */
        @Test
        @DisplayName("Prints each 10 % step exactly once when progressing continuously")
        void shouldPrintEachTenPercentStepOnceWhenProgressingContinuously() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(1000L, ProgressBar.Mode.PLAIN)) {

                // When
                for (long bytes = 0L; bytes <= 1000L; bytes++) {
                    progressBar.update(bytes);
                }
            }

            // Then
            assertThat(plainPercentages()).containsExactly(0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100);
        }

        /**
         * A jump over several steps prints only the highest step crossed instead of a burst of lines.
         */
        @Test
        @DisplayName("Prints only the highest crossed step when progress jumps")
        void shouldPrintOnlyHighestCrossedStepWhenProgressJumps() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.PLAIN)) {

                // When
                progressBar.update(0L);
                progressBar.update(35L);
                progressBar.update(39L);
                progressBar.update(100L);
            }

            // Then
            assertThat(plainPercentages()).containsExactly(0, 30, 100);
        }

        /**
         * Plain lines include throughput and ETA as well.
         */
        @Test
        @DisplayName("Includes throughput and ETA in plain lines")
        void shouldIncludeThroughputAndEtaWhenPrintingPlainLine() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L * MIB, ProgressBar.Mode.PLAIN)) {
                clock.set(ONE_SECOND_NANOS);

                // When
                progressBar.update(50L * MIB);
            }

            // Then
            assertThat(outBuffer.toString()).isEqualTo("  50 % |   50.0 MB/s | ETA 00:00:01" + System.lineSeparator());
        }

        /**
         * Plain output contains neither escape sequences nor carriage returns, so it stays readable in log files.
         */
        @Test
        @DisplayName("Writes no escape sequences or carriage returns")
        void shouldWriteNoEscapeSequencesWhenInPlainMode() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.PLAIN)) {

                // When
                for (long bytes = 0L; bytes <= 100L; bytes++) {
                    progressBar.update(bytes);
                }
            }

            // Then
            assertThat(outBuffer.toString()).doesNotContain("\u001B", "\r");
        }
    }

    /**
     * Tests for the {@link ProgressBar.Mode#SILENT} mode.
     */
    @Nested
    class SilentModeTests {

        /**
         * In silent mode, neither updates nor closing produce any output.
         */
        @Test
        @DisplayName("Produces no output at all")
        void shouldProduceNoOutputWhenInSilentMode() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.SILENT)) {

                // When
                for (long bytes = 0L; bytes <= 100L; bytes++) {
                    progressBar.update(bytes);
                }
            }

            // Then
            assertThat(outBuffer.toString()).isEmpty();
        }
    }

    /**
     * Tests for boundary values and invalid input.
     */
    @Nested
    class BoundaryAndValidationTests {

        /**
         * Byte counts beyond the total are shown as 100 %, never more.
         */
        @Test
        @DisplayName("Caps the percentage at 100 when bytes exceed the total")
        void shouldCapAtHundredPercentWhenBytesExceedTotal() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.PLAIN)) {

                // When
                progressBar.update(250L);
                progressBar.update(Long.MAX_VALUE);
            }

            // Then
            assertThat(plainPercentages()).containsExactly(100);
        }

        /**
         * A total of zero bytes (empty file) must not cause a division by zero.
         */
        @Test
        @DisplayName("Handles a total of zero bytes without failing")
        void shouldHandleZeroTotalWhenFileIsEmpty() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(0L, ProgressBar.Mode.PLAIN)) {

                // When
                progressBar.update(0L);
            }

            // Then
            assertThat(plainPercentages()).containsExactly(0);
        }

        /**
         * A negative total is rejected.
         */
        @Test
        @DisplayName("Throws when the total is negative")
        void shouldThrowWhenTotalIsNegative() {
            // Given / When / Then
            assertThatThrownBy(() -> createProgressBar(-1L, ProgressBar.Mode.PLAIN))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("totalBytes");
        }

        /**
         * A negative byte count is rejected.
         */
        @Test
        @DisplayName("Throws when the processed byte count is negative")
        void shouldThrowWhenBytesProcessedIsNegative() {
            // Given
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.PLAIN)) {

                // When / Then
                assertThatThrownBy(() -> progressBar.update(-1L))
                        .isInstanceOf(IllegalArgumentException.class)
                        .hasMessageContaining("bytesProcessed");
            }
        }

        /**
         * A missing logger is rejected.
         */
        @Test
        @DisplayName("Throws when the logger is null")
        void shouldThrowWhenLoggerIsNull() {
            // Given / When / Then
            assertThatThrownBy(() -> new ProgressBar(null, 100L, ProgressBar.Mode.PLAIN))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessageContaining("logger");
        }

        /**
         * A missing mode is rejected.
         */
        @Test
        @DisplayName("Throws when the mode is null")
        void shouldThrowWhenModeIsNull() {
            // Given / When / Then
            assertThatThrownBy(() -> new ProgressBar(logger, 100L, null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessageContaining("mode");
        }

        /**
         * A missing clock is rejected.
         */
        @Test
        @DisplayName("Throws when the clock is null")
        void shouldThrowWhenClockIsNull() {
            // Given / When / Then
            assertThatThrownBy(() -> new ProgressBar(logger, 100L, ProgressBar.Mode.PLAIN, null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessageContaining("nanoClock");
        }
    }

    /**
     * Tests for {@link ProgressBar#restoreCursorIfHidden(PrintStream)}.
     */
    @Nested
    class RestoreCursorTests {

        /**
         * While an interactive bar is open, the shutdown hook shows the cursor and terminates the line; a later close
         * does not show the cursor a second time.
         */
        @Test
        @DisplayName("Restores the cursor once when an interactive bar is open")
        void shouldRestoreCursorOnceWhenInteractiveBarIsOpen() {
            // Given
            final ByteArrayOutputStream hookOutput = new ByteArrayOutputStream();
            final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.INTERACTIVE);

            // When
            ProgressBar.restoreCursorIfHidden(new PrintStream(hookOutput, true, StandardCharsets.UTF_8));
            progressBar.close();

            // Then
            assertThat(hookOutput.toString(StandardCharsets.UTF_8))
                    .isEqualTo(ProgressBar.SHOW_CURSOR + System.lineSeparator());
            assertThat(countInOutput(ProgressBar.SHOW_CURSOR)).isZero();
        }

        /**
         * Without a hidden cursor (e.g. after normal completion or in plain mode), nothing is written.
         */
        @Test
        @DisplayName("Writes nothing when the cursor is not hidden")
        void shouldWriteNothingWhenCursorIsNotHidden() {
            // Given
            final ByteArrayOutputStream hookOutput = new ByteArrayOutputStream();
            try (final ProgressBar progressBar = createProgressBar(100L, ProgressBar.Mode.PLAIN)) {
                progressBar.update(100L);
            }

            // When
            ProgressBar.restoreCursorIfHidden(new PrintStream(hookOutput, true, StandardCharsets.UTF_8));

            // Then
            assertThat(hookOutput.size()).isZero();
        }

        /**
         * A missing stream is rejected.
         */
        @Test
        @DisplayName("Throws when the stream is null")
        void shouldThrowWhenStreamIsNull() {
            // Given / When / Then
            assertThatThrownBy(() -> ProgressBar.restoreCursorIfHidden(null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessageContaining("out");
        }
    }

    /**
     * Tests for {@link ProgressBar#formatThroughput(double)} and {@link ProgressBar#formatEta(long)}.
     */
    @Nested
    class FormattingTests {

        /**
         * The throughput is shown in the largest fitting binary unit with one decimal place.
         *
         * @param bytesPerSecond The throughput in bytes per second.
         * @param expected The expected text.
         */
        @ParameterizedTest(name = "{0} -> {1}")
        @CsvSource(delimiter = '|', value = {
                "0                   | 0.0 B/s",
                "1023                | 1023.0 B/s",
                "1024                | 1.0 KB/s",
                "1536                | 1.5 KB/s",
                "1048576             | 1.0 MB/s",
                "1073741824          | 1.0 GB/s",
                "1099511627776       | 1.0 TB/s",
                "1125899906842624    | 1024.0 TB/s"
        })
        @DisplayName("Formats the throughput in the largest fitting unit")
        void shouldFormatThroughputInLargestFittingUnitWhenGivenBytesPerSecond(final double bytesPerSecond,
                final String expected) {
            // Given / When
            final String formatted = ProgressBar.formatThroughput(bytesPerSecond);

            // Then
            assertThat(formatted).isEqualTo(expected);
        }

        /**
         * The ETA is shown as hours, minutes and seconds; hours are not wrapped at 24.
         *
         * @param seconds The remaining seconds.
         * @param expected The expected text.
         */
        @ParameterizedTest(name = "{0} s -> {1}")
        @CsvSource(delimiter = '|', value = {
                "0      | 00:00:00",
                "59     | 00:00:59",
                "60     | 00:01:00",
                "3599   | 00:59:59",
                "3723   | 01:02:03",
                "90000  | 25:00:00",
                "360000 | 100:00:00"
        })
        @DisplayName("Formats the ETA as hours, minutes and seconds")
        void shouldFormatEtaAsHoursMinutesSecondsWhenGivenSeconds(final long seconds, final String expected) {
            // Given / When
            final String formatted = ProgressBar.formatEta(seconds);

            // Then
            assertThat(formatted).isEqualTo(expected);
        }
    }
}
