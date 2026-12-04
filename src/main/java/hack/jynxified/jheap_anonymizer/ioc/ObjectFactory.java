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
import net.lingala.zip4j.io.outputstream.ZipOutputStream;
import net.lingala.zip4j.model.ZipParameters;
import net.lingala.zip4j.model.enums.AesKeyStrength;
import net.lingala.zip4j.model.enums.CompressionLevel;
import net.lingala.zip4j.model.enums.CompressionMethod;
import net.lingala.zip4j.model.enums.EncryptionMethod;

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

	/**
	 * Creates an output stream that writes the anonymized heap dump directly as the single entry of a new ZIP file,
	 * compressed with Deflate (level NORMAL). If a password is given, the entry is encrypted with AES-256; otherwise
	 * the ZIP file is not encrypted. Closing the returned stream closes the entry and completes the ZIP file.
	 *
	 * @param zipFile The ZIP file to create; an existing file is overwritten.
	 * @param entryName The name of the heap dump entry inside the ZIP file.
	 * @param bufferSize The size of the write buffer in bytes.
	 * @param relatedInStream The heap dump being anonymized; provides the file ID and identifier size.
	 * @param password The password used for AES-256 encryption, or {@code null} for no encryption. It must not be
	 *        empty and is not copied, so the caller must not wipe it before the returned stream has been closed.
	 * @return A new heap dump output stream; the caller is responsible for closing it.
	 * @throws NullPointerException If {@code zipFile}, {@code entryName} or {@code relatedInStream} is {@code null}.
	 * @throws IllegalArgumentException If {@code password} is empty.
	 * @throws IOException If the ZIP file cannot be created or written to.
	 */
	public HprofOutputStream createCompressedHprofOutputStream(
			final File zipFile,
			final String entryName,
			final int bufferSize,
			final HprofInputStream relatedInStream,
			final char[] password)
					throws IOException {
		Objects.requireNonNull(zipFile, "zipFile");
		Objects.requireNonNull(entryName, "entryName");
		Objects.requireNonNull(relatedInStream, "relatedInStream");
		if( password != null && password.length == 0 ) {
			throw new IllegalArgumentException("ZIP password must not be empty; pass null to disable encryption");
		}

		final ZipOutputStream zipStream = new ZipOutputStream(new FileOutputStream(zipFile), password);
		try {
			zipStream.putNextEntry(createZipParameters(entryName, password != null));
			return new HprofOutputStream(zipStream, bufferSize, relatedInStream.getFileId(), relatedInStream.getIdentifierSize());
		}
		catch(IOException | RuntimeException e) {
			closeAfterFailure(zipStream, e);
			throw e;
		}
	}

	/**
	 * Creates the ZIP parameters for the heap dump entry: Deflate with level NORMAL and, if requested, AES-256
	 * encryption.
	 *
	 * @param entryName The name of the entry inside the ZIP file.
	 * @param encrypt Whether the entry is encrypted with AES-256.
	 * @return The ZIP parameters for the entry.
	 */
	private static ZipParameters createZipParameters(final String entryName, final boolean encrypt) {
		final ZipParameters parameters = new ZipParameters();
		parameters.setFileNameInZip(entryName);
		parameters.setCompressionMethod(CompressionMethod.DEFLATE);
		parameters.setCompressionLevel(CompressionLevel.NORMAL);
		if( encrypt ) {
			parameters.setEncryptFiles(true);
			parameters.setEncryptionMethod(EncryptionMethod.AES);
			parameters.setAesKeyStrength(AesKeyStrength.KEY_STRENGTH_256);
		}
		return parameters;
	}

	/**
	 * Closes a ZIP stream whose initialization has failed, so that the file handle is released. A failure while
	 * closing is attached to the original exception as a suppressed exception.
	 *
	 * @param zipStream The ZIP stream to close.
	 * @param cause The exception that caused the initialization to fail.
	 */
	private static void closeAfterFailure(final ZipOutputStream zipStream, final Exception cause) {
		try {
			zipStream.close();
		}
		catch(IOException closeException) {
			cause.addSuppressed(closeException);
		}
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
