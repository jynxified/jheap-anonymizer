package hack.jynxified.jheap_anonymizer.cli;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

import hack.jynxified.jheap_anonymizer.app.AnonymizationLevel;
import picocli.CommandLine.Command;
import picocli.CommandLine.ITypeConverter;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;
import picocli.CommandLine.TypeConversionException;

@Command
public class ParamsMixin {

	/** The smallest accepted buffer size in megabytes. */
	public static final int MIN_BUFFER_SIZE_IN_MEGABYTES = 1;

	/**
	 * The largest accepted buffer size in megabytes. The buffer is a Java byte array whose size in bytes is an
	 * {@code int}, so it must not exceed {@link Integer#MAX_VALUE}; 2047 MB is the largest whole megabyte value that
	 * fits.
	 */
	public static final int MAX_BUFFER_SIZE_IN_MEGABYTES = 2047;

	/** The number of bytes in one megabyte (MB, based on 1024). */
	private static final int BYTES_PER_MEGABYTE = 1024 * 1024;

	@Spec(Spec.Target.MIXEE)
    CommandSpec mixee;
	
	@Option(names = {"-a", "--anonymization"}, defaultValue = "STANDARD")
	private AnonymizationLevel anonymizationLevel;

	/** The size of the read and write buffers in megabytes, set via {@code -b|--buffer-size}. */
	@Option(names = {"-b", "--buffer-size"}, defaultValue = "10", converter = BufferSizeConverter.class)
	private int bufferSizeInMegabytes;

	/** Whether anonymized heap dumps are written directly into ZIP files, set via {@code -c|--compress}. */
	@Option(names = {"-c", "--compress"}, defaultValue = "false")
	private boolean compressionEnabled;

	@Option(names = {"-d", "--destination"})
	private Path destinationPath;
	
	@Option(names = {"-v", "--verbose"}, defaultValue = "false")
	private boolean verboseMode;

	@Option(names = {"-vv", "--ultraverbose"}, defaultValue = "false")
	private boolean ultraVerboseMode;

	@Parameters
    private List<File> heapDumpFiles;

	public AnonymizationLevel getAnonymizationLevel() {
		return anonymizationLevel;
	}

	/**
	 * Returns the size of the read and write buffers used for processing heap dumps.
	 *
	 * @return The buffer size in bytes.
	 */
	public int getBufferSizeInBytes() {
		return bufferSizeInMegabytes * BYTES_PER_MEGABYTE;
	}

	/**
	 * Returns whether anonymized heap dumps are written directly into ZIP files instead of plain HPROF files.
	 *
	 * @return {@code true} if {@code -c|--compress} is set, otherwise {@code false}.
	 */
	public boolean isCompressionEnabled() {
		return compressionEnabled;
	}

	public Path getDestinationPath() {
		return destinationPath;
	}
	
	public void setDestinationPath(final Path destinationPath) {
		this.destinationPath = Objects.requireNonNull(destinationPath, "destinationPath is null");
	}

	public boolean isVerboseMode() {
		return verboseMode;
	}

	public boolean isUltraVerboseMode() {
		return ultraVerboseMode;
	}

	public List<File> getHeapDumpFiles() {
		return heapDumpFiles;
	}

	@Override
	public String toString() {
		return "ParamsMixin [mixee=" + mixee + ", anonymizationLevel=" + anonymizationLevel + ", bufferSizeInMegabytes="
				+ bufferSizeInMegabytes + ", compressionEnabled=" + compressionEnabled + ", destinationPath=" + destinationPath + ", verboseMode=" + verboseMode
				+ ", ultraVerboseMode=" + ultraVerboseMode + ", heapDumpFiles=" + heapDumpFiles + "]";
	}

	/**
	 * Converts the value of the {@code -b|--buffer-size} option into a buffer size in megabytes and rejects values
	 * outside the range {@value #MIN_BUFFER_SIZE_IN_MEGABYTES} to {@value #MAX_BUFFER_SIZE_IN_MEGABYTES}.
	 */
	static final class BufferSizeConverter implements ITypeConverter<Integer> {

		/**
		 * Converts the given option value into a buffer size in megabytes.
		 *
		 * @param value The option value as given on the command line.
		 * @return The buffer size in megabytes.
		 * @throws TypeConversionException If the value is not a whole number or lies outside the accepted range.
		 */
		@Override
		public Integer convert(final String value) {
			final int bufferSize;
			try {
				bufferSize = Integer.parseInt(value.trim());
			} catch (final NumberFormatException e) {
				throw new TypeConversionException(invalidValueMessage(value));
			}
			if (bufferSize < MIN_BUFFER_SIZE_IN_MEGABYTES || bufferSize > MAX_BUFFER_SIZE_IN_MEGABYTES) {
				throw new TypeConversionException(invalidValueMessage(value));
			}
			return bufferSize;
		}

		/**
		 * Builds the error message for an invalid buffer size.
		 *
		 * @param value The rejected option value.
		 * @return An error message naming the rejected value and the accepted range.
		 */
		private static String invalidValueMessage(final String value) {
			return String.format("'%s' is not a valid buffer size. Specify a whole number of megabytes from %d to %d.",
					value, MIN_BUFFER_SIZE_IN_MEGABYTES, MAX_BUFFER_SIZE_IN_MEGABYTES);
		}
	}
}
