package hack.jynxified.jheap_anonymizer.cli;

import java.io.PrintStream;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

/**
 * <p>Console progress indicator for a task with a known total amount of bytes. Besides the percentage, it shows the
 * average throughput since start and the estimated time of arrival (ETA).</p>
 * <p>The display is only refreshed when the integer percentage changes. In the common case, {@link #update(long)}
 * therefore costs a single comparison, which makes it cheap enough to be called once per HPROF record. Depending on
 * the {@link Mode}, the progress is drawn as a single line that is redrawn in place, printed as plain lines in
 * 10 % steps, or not shown at all.</p>
 * <p>Instances are not thread-safe; they are meant to be used by a single processing thread within a
 * try-with-resources block, so that the cursor is restored and the line is terminated even if processing fails.</p>
 */
public final class ProgressBar implements AutoCloseable
{
	/**
	 * Output modes of a {@link ProgressBar}.
	 */
	public enum Mode
	{
		/** A single line redrawn in place using a carriage return and ANSI escape sequences; for terminals. */
		INTERACTIVE,

		/** One plain line per 10 % step without any escape sequences; for redirected output like files or pipes. */
		PLAIN,

		/** No output at all; used in verbose modes, whose log lines would otherwise interleave with the bar. */
		SILENT;

		/**
		 * Selects the appropriate mode for the current output situation.
		 *
		 * @param verboseOutput {@code true} if verbose or ultra-verbose logging is active.
		 * @param interactiveTerminal {@code true} if the standard output is attached to an interactive terminal.
		 * @return {@link #SILENT} for verbose output, otherwise {@link #INTERACTIVE} for terminals and {@link #PLAIN}
		 *         for redirected output.
		 */
		public static Mode of(final boolean verboseOutput, final boolean interactiveTerminal)
		{
			if( verboseOutput ) {
				return SILENT;
			}
			return interactiveTerminal ? INTERACTIVE : PLAIN;
		}
	}

	/** Width of the bar itself in characters; keeps the whole line (about 70 characters) within 80 columns. */
	static final int BAR_WIDTH = 30;

	/** Step width in percent at which progress lines are printed in {@link Mode#PLAIN} mode. */
	static final int PLAIN_STEP_PERCENT = 10;

	/** ANSI sequence: return to the start of the line and erase the entire line. */
	static final String CLEAR_LINE = "\r\033[2K";

	/** ANSI sequence: hide the cursor, so that it does not flicker at the start of the redrawn line. */
	static final String HIDE_CURSOR = "\033[?25l";

	/** ANSI sequence: show the cursor again. */
	static final String SHOW_CURSOR = "\033[?25h";

	/** Placeholder shown as long as no throughput (and therefore no ETA) can be computed yet. */
	static final String UNKNOWN_THROUGHPUT = "n/a";

	/** Placeholder for the ETA as long as it cannot be computed yet. */
	static final String UNKNOWN_ETA = "--:--:--";

	/** Number of nanoseconds per second. */
	private static final double NANOS_PER_SECOND = 1_000_000_000.0;

	/** Base of the binary unit prefixes used for the throughput. */
	private static final double UNIT_BASE = 1024.0;

	/** Throughput units, each {@link #UNIT_BASE} times larger than the previous one. */
	private static final String[] THROUGHPUT_UNITS = {"B/s", "KB/s", "MB/s", "GB/s", "TB/s"};

	/**
	 * Tracks whether the cursor is currently hidden by any progress bar. It is static, since the shutdown hook in
	 * {@link #restoreCursorIfHidden(PrintStream)} must be able to restore the cursor, e.g. after Ctrl+C.
	 */
	private static final AtomicBoolean CURSOR_HIDDEN = new AtomicBoolean(false);

	/** Logger used for all output. */
	private final Logger logger;

	/** Total number of bytes that represents 100 %; at least 1 to avoid divisions by zero. */
	private final long totalBytes;

	/** Output mode. */
	private final Mode mode;

	/** Clock in nanoseconds; replaceable for tests. */
	private final LongSupplier nanoClock;

	/** Clock value at creation, used to compute throughput and ETA. */
	private final long startNanos;

	/** Smallest byte count at which the next percentage is reached; below it, updates are ignored. */
	private long nextRedrawAtBytes = 0L;

	/** Most recently rendered percentage, or -1 if nothing has been rendered yet. */
	private int lastPercent = -1;

	/** Most recently printed step in {@link Mode#PLAIN} mode, or -1 if nothing has been printed yet. */
	private int lastPlainStep = -1;

	/** Whether {@link #close()} has already been called. */
	private boolean closed = false;

	/**
	 * Creates a progress bar that measures time with {@link System#nanoTime()}. In {@link Mode#INTERACTIVE} mode,
	 * the cursor is hidden immediately.
	 *
	 * @param logger The logger used for all output.
	 * @param totalBytes The total number of bytes that represents 100 %.
	 * @param mode The output mode.
	 * @throws NullPointerException If {@code logger} or {@code mode} is {@code null}.
	 * @throws IllegalArgumentException If {@code totalBytes} is negative.
	 */
	public ProgressBar(final Logger logger, final long totalBytes, final Mode mode)
	{
		this(logger, totalBytes, mode, System::nanoTime);
	}

	/**
	 * Creates a progress bar with a custom clock. In {@link Mode#INTERACTIVE} mode, the cursor is hidden immediately.
	 *
	 * @param logger The logger used for all output.
	 * @param totalBytes The total number of bytes that represents 100 %.
	 * @param mode The output mode.
	 * @param nanoClock The clock in nanoseconds used to compute throughput and ETA.
	 * @throws NullPointerException If {@code logger}, {@code mode} or {@code nanoClock} is {@code null}.
	 * @throws IllegalArgumentException If {@code totalBytes} is negative.
	 */
	ProgressBar(final Logger logger, final long totalBytes, final Mode mode, final LongSupplier nanoClock)
	{
		this.logger = Objects.requireNonNull(logger, "logger is null");
		this.mode = Objects.requireNonNull(mode, "mode is null");
		this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock is null");
		if( totalBytes < 0L ) {
			throw new IllegalArgumentException("totalBytes must not be negative, but was " + totalBytes);
		}
		this.totalBytes = Math.max(1L, totalBytes);
		this.startNanos = nanoClock.getAsLong();

		if( mode == Mode.INTERACTIVE && CURSOR_HIDDEN.compareAndSet(false, true) ) {
			logger.status("%s", HIDE_CURSOR);
		}
	}

	/**
	 * Reports the number of bytes processed so far. The display is only refreshed when the integer percentage has
	 * changed since the last refresh; values beyond the total are treated as 100 %.
	 *
	 * @param bytesProcessed The number of bytes processed so far.
	 * @throws IllegalArgumentException If {@code bytesProcessed} is negative.
	 */
	public void update(final long bytesProcessed)
	{
		if( bytesProcessed < 0L ) {
			throw new IllegalArgumentException("bytesProcessed must not be negative, but was " + bytesProcessed);
		}
		if( bytesProcessed < nextRedrawAtBytes || mode == Mode.SILENT ) {
			return;
		}

		final long clampedBytes = Math.min(bytesProcessed, totalBytes);
		final int percent = (int) (clampedBytes * 100L / totalBytes);
		// Smallest byte count that yields the next percentage, i.e. ceil((percent + 1) * totalBytes / 100).
		nextRedrawAtBytes = ((percent + 1L) * totalBytes + 99L) / 100L;

		if( percent != lastPercent ) {
			lastPercent = percent;
			render(percent, clampedBytes);
		}
	}

	/**
	 * Renders the given state according to the mode.
	 *
	 * @param percent The percentage to show, between 0 and 100.
	 * @param bytesProcessed The number of bytes processed so far, at most {@link #totalBytes}.
	 */
	private void render(final int percent, final long bytesProcessed)
	{
		final String statistics = formatStatistics(percent, bytesProcessed);

		if( mode == Mode.INTERACTIVE ) {
			final int filled = percent * BAR_WIDTH / 100;
			logger.status("%s %3d %% |%s%s| %s", CLEAR_LINE, percent,
					"=".repeat(filled), " ".repeat(BAR_WIDTH - filled), statistics);
			return;
		}

		// PLAIN: print only the highest step crossed, so that large jumps do not produce a burst of lines.
		final int step = percent / PLAIN_STEP_PERCENT * PLAIN_STEP_PERCENT;
		if( step > lastPlainStep ) {
			lastPlainStep = step;
			logger.info(" %3d %% | %s", step, statistics);
		}
	}

	/**
	 * Formats throughput and ETA based on the time elapsed since creation. Below 1 %, both are shown as unknown: the
	 * 0 % state is drawn right after reading the file header, so any estimate based on it would be meaningless.
	 *
	 * @param percent The percentage shown, between 0 and 100.
	 * @param bytesProcessed The number of bytes processed so far, at most {@link #totalBytes}.
	 * @return The formatted statistics, e.g. {@code "  512.3 MB/s | ETA 00:01:23"}.
	 */
	private String formatStatistics(final int percent, final long bytesProcessed)
	{
		final long elapsedNanos = nanoClock.getAsLong() - startNanos;
		if( percent == 0 || elapsedNanos <= 0L ) {
			return String.format("%11s | ETA %s", UNKNOWN_THROUGHPUT, UNKNOWN_ETA);
		}

		final double bytesPerSecond = bytesProcessed * NANOS_PER_SECOND / elapsedNanos;
		final long remainingSeconds = (long) Math.ceil((totalBytes - bytesProcessed) / bytesPerSecond);
		return String.format("%11s | ETA %s", formatThroughput(bytesPerSecond), formatEta(remainingSeconds));
	}

	/**
	 * Formats a throughput in the largest fitting binary unit, e.g. {@code "512.3 MB/s"}.
	 *
	 * @param bytesPerSecond The throughput in bytes per second; must not be negative.
	 * @return The formatted throughput with one decimal place.
	 */
	static String formatThroughput(final double bytesPerSecond)
	{
		double value = bytesPerSecond;
		int unitIndex = 0;
		while( value >= UNIT_BASE && unitIndex < THROUGHPUT_UNITS.length - 1 ) {
			value /= UNIT_BASE;
			unitIndex++;
		}
		return String.format(Locale.ROOT, "%.1f %s", value, THROUGHPUT_UNITS[unitIndex]);
	}

	/**
	 * Formats a remaining duration as {@code hours:minutes:seconds}. Hours are not wrapped at 24.
	 *
	 * @param seconds The remaining duration in seconds; must not be negative.
	 * @return The formatted duration, e.g. {@code "01:02:03"}.
	 */
	static String formatEta(final long seconds)
	{
		return String.format("%02d:%02d:%02d", seconds / 3600L, (seconds / 60L) % 60L, seconds % 60L);
	}

	/**
	 * Completes the progress bar: in {@link Mode#INTERACTIVE} mode, the cursor is shown again and the line is
	 * terminated, so that subsequent output does not overwrite it. Calling this method more than once has no effect.
	 */
	@Override
	public void close()
	{
		if( closed ) {
			return;
		}
		closed = true;

		if( mode == Mode.INTERACTIVE ) {
			if( CURSOR_HIDDEN.compareAndSet(true, false) ) {
				logger.status("%s", SHOW_CURSOR);
			}
			if( lastPercent >= 0 ) {
				logger.status("%n");
			}
		}
	}

	/**
	 * Shows the cursor again and terminates the current line if a progress bar has hidden the cursor and has not been
	 * closed yet. Intended for a JVM shutdown hook (e.g. on Ctrl+C), where {@link #close()} is no longer reached.
	 *
	 * @param out The stream to write to, typically {@link System#out}.
	 * @throws NullPointerException If {@code out} is {@code null}.
	 */
	public static void restoreCursorIfHidden(final PrintStream out)
	{
		Objects.requireNonNull(out, "out is null");
		if( CURSOR_HIDDEN.compareAndSet(true, false) ) {
			out.print(SHOW_CURSOR + System.lineSeparator());
			out.flush();
		}
	}
}
