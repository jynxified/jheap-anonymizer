package hack.jynxified.jheap_anonymizer.ioc;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Objects;

import hack.jynxified.jheap_anonymizer.app.AnonymizerRecordProcessor;
import hack.jynxified.jheap_anonymizer.app.HprofInputStream;
import hack.jynxified.jheap_anonymizer.app.HprofOutputStream;
import hack.jynxified.jheap_anonymizer.cli.Logger;
import hack.jynxified.jheap_anonymizer.cli.OutputMixin;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;
import hack.jynxified.jheap_anonymizer.cli.ProgressBar;
import hack.jynxified.jheap_anonymizer.cli.TerminalDetector;

public class ObjectFactory {

	public Logger createLogger(
			final OutputMixin outputMixin, 
			final ParamsMixin paramsMixin) {
		return new Logger(outputMixin.out(), outputMixin.err(), paramsMixin.isVerboseMode(), paramsMixin.isUltraVerboseMode());
	}
	
	public HprofInputStream createHprofInputStream(
			final File file, 
			final int bufferSize)
					throws FileNotFoundException, IOException {
		Objects.requireNonNull(file, "file");
		return new HprofInputStream(new FileInputStream(file), bufferSize);
	}

	public HprofOutputStream createHprofOutputStream(
			final File file, 
			final int bufferSize, 
			final HprofInputStream relatedInStream)
					throws IOException {
		Objects.requireNonNull(file, "file");
		return new HprofOutputStream(new FileOutputStream(file), bufferSize, relatedInStream.getFileId(), relatedInStream.getIdentifierSize());
	}
	
	public AnonymizerRecordProcessor createAnonymizerRecordProcessor(
			final HprofInputStream inStream, 
			final HprofOutputStream outStream)
					throws IOException {
		return new AnonymizerRecordProcessor(inStream, outStream);
	}

	/**
	 * Creates a progress bar whose mode matches the current output situation: silent in verbose modes, redrawn in
	 * place in an interactive terminal, and plain 10 % step lines for redirected output.
	 *
	 * @param logger The logger used for all output; also determines whether verbose output is active.
	 * @param totalBytes The total number of bytes that represents 100 %.
	 * @return A new progress bar; the caller is responsible for closing it.
	 * @throws NullPointerException If {@code logger} is {@code null}.
	 * @throws IllegalArgumentException If {@code totalBytes} is negative.
	 */
	public ProgressBar createProgressBar(
			final Logger logger,
			final long totalBytes) {
		Objects.requireNonNull(logger, "logger");
		final ProgressBar.Mode mode = ProgressBar.Mode.of(
				logger.isVerboseMode() || logger.isUltraVerboseMode(), TerminalDetector.isInteractiveTerminal());
		return new ProgressBar(logger, totalBytes, mode);
	}
}
