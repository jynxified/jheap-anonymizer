package hack.jynxified.jheap_anonymizer.app;

import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.time.Duration;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.function.Function;

import hack.jynxified.jheap_anonymizer.cli.Logger;
import hack.jynxified.jheap_anonymizer.cli.OutputMixin;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;
import hack.jynxified.jheap_anonymizer.cli.ProgressBar;
import hack.jynxified.jheap_anonymizer.ioc.ObjectFactory;
import hack.jynxified.jheap_anonymizer.ioc.ObjectRegistrar;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

/**
 * <p>A tool for anonymizing Java heap dumps (HPROF files) by replacing all security-sensitive live and user data,
 * like actual variable values, with random values.
 * </p>
 * <p>Three anonymizing levels are supported:
 * <ul>
 * <li><code><strong>STANDARD</strong></code>: Anonymizes live data.</li>
 * <li><code><strong>EXTENDED</strong></code>: Anonymizes live data, constants and static variable values.</li>
 * <li><code><strong>MAXIMUM</strong></code>: Anonymizes live data, constants, static variable values, and all internal
 * names and values, except JDK class names and the structure of array class names.</li>
 * </ul>
 * </p>
 * <p>
 * It guarantees that post-analysis using tools like Eclipse Memory Analyzer (MAT) remains completely unaffected.
 * An anonymized heap dump produces identical metrics for Shallow Heap, Retained Heap, major memory consumers, and
 * object dependency graphs compared to the original dump.
 * </p>
 * <p>Written by @Jynx<br/>
 * <a href="https://github.com/jynxified">GitHub</a><br/>
 * <a href="https://jynxified.wordpress.com/">BLOG</a><br/>
 * <a href="mailto:jynxified@proton.me">Mail</a></p>
 * <p>
 * <strong>History:</strong>
 * <ul>
 * <li>1.0.0 (2026-10-06) - Initial version.</li>
 * </ul>
 * </p>
 */
@Command(name = "jheap-anonymizer")
public final class JHeapAnonymizerApplication implements Callable<Integer>
{
	private static final SimpleDateFormat DATE_FORMATTER = new SimpleDateFormat("yyyyMMdd-HHmmss");

	/** The environment variable holding the password for encrypting ZIP files created with {@code -c|--compress}. */
	static final String ZIP_PASSWORD_ENVIRONMENT_VARIABLE = "JHEAP_ANONYMIZER_ZIP_PASSWORD";

	/** The file name extension appended to the destination file when compression is enabled. */
	private static final String ZIP_FILE_EXTENSION = ".zip";

	@Mixin
    private OutputMixin io;

	@Mixin
	private ParamsMixin params;
	
	@Option(names = {"-h", "--help"})
	private boolean showHelp;
	
	private ObjectFactory objFactory = null;
	private Logger logger = null;

	/** Looks up environment variables by name; replaceable in tests. */
	Function<String, String> environment = System::getenv;

	/**
	 * Handles a single record during a pass over a heap dump.
	 */
	@FunctionalInterface
	private interface RecordHandler
	{
		/**
		 * Handles the given record.
		 *
		 * @param record The record read from the heap dump; never {@code null}.
		 * @throws IOException If the record cannot be processed.
		 */
		void handle(HprofRecord record) throws IOException;
	}

	/**
	 * The main entry point for the application. Initializes and executes the {@link JHeapAnonymizerApplication}
	 * command-line interface with the provided arguments and terminates the JVM with the resulting exit code.
	 *
	 * @param args The command-line arguments passed to the application.
	 */
	public static void main(final String[] args)
    {
		// Restores the cursor if the JVM is terminated (e.g. by Ctrl+C) while a progress bar has hidden it.
		Runtime.getRuntime().addShutdownHook(new Thread(() -> ProgressBar.restoreCursorIfHidden(System.out)));
		
    	System.exit(new CommandLine(new JHeapAnonymizerApplication()).execute(args));
    }
	
	/**
	 * The core logic of the application.
	 */
	@Override
	public Integer call() {
		
		// Create object factory and logger and register it with the central registrar.
		// This allows all parts of the application to access it.
		objFactory = new ObjectFactory();
		logger = objFactory.createLogger(io, params);

    	ObjectRegistrar.register(io, params, objFactory, logger);

		try {

			logger.info("----------------------------------------------------------------------------------");
			logger.info("                           Anonymize Java Heap Dumps");
			logger.info("----------------------------------------------------------------------------------");
			logger.info("                                Version 1.0.0");
			logger.info("----------------------------------------------------------------------------------");
			logger.info("      jynxified@proton.me | github.com/jynxified | jynxified.wordpress.com");
			logger.info("----------------------------------------------------------------------------------");
			logger.info();
	    	
	    	if(showHelp) {
	    		showHelp();
	    		return 0;
	    	}
	    	
	    	validateOutputDirectory();
	    	
	    	processHeapDumps();
	    	
			return 0;
			
		} catch(Exception e) {
			io.err().println("# ERROR: Execution has failed: " + e.getMessage());
			return 1;
		}
	}
	
	/**
	 * Displays a help message with all available command-line parameters.
	 */
	private void showHelp() {
		
		logger.info("Usage: jheap-anonymizer [OPTIONS] PATH|PATTERN [PATH|PATTERN ...]");
		logger.info();
		logger.info("  -a, --anonymization=LEVEL\tOPTIONAL. Sets the anonymization level. Three values are supported:");
		logger.info();
		logger.info("\t\t\t\t   STANDARD: Anonymizes live data.");
		logger.info("\t\t\t\t   EXTENDED: Anonymizes live data, constants and static variable values.");
		logger.info("\t\t\t\t   MAXIMUM : Anonymizes live data, constants, static variable values,");
		logger.info("\t\t\t\t             and all class, method, and variable names (except JDK classes).");
		logger.info();
		logger.info("\t\t\t\tIf this option is omitted, STANDARD is used by default.");
		logger.info();
		logger.info("  -b, --buffer-size=SIZE\tOPTIONAL. Sets the size of the read and write buffers in megabytes (MB).");
		logger.info("\t\t\t\tValid values are whole numbers from 1 to 2047. If this option is omitted,");
		logger.info("\t\t\t\t10 MB is used by default.");
		logger.info();
		logger.info("  -c, --compress\t\tOPTIONAL. Writes each anonymized heap dump directly into a ZIP file (Deflate)");
		logger.info("\t\t\t\tinstead of a plain HPROF file. If the environment variable");
		logger.info("\t\t\t\t" + ZIP_PASSWORD_ENVIRONMENT_VARIABLE + " is set and not empty, the ZIP file is");
		logger.info("\t\t\t\tencrypted with AES-256 using its value as password; otherwise it is not");
		logger.info("\t\t\t\tencrypted.");
		logger.info();
		logger.info("  -d, --destination=PATH\tOPTIONAL. Specifies the directory where anonymized heap dump files will");
		logger.info("\t\t\t\tbe stored. If this option is omitted, a subdirectory is created in the");
		logger.info("\t\t\t\tsystem's temporary directory by default, and the heap dump files are");
		logger.info("\t\t\t\tstored there.");
		logger.info();
		logger.info("\t\t\t\tIf a path is specified but does not exist yet, the program automatically");
		logger.info("\t\t\t\tand recursively creates all required (sub-)directories.");
		logger.info();
		logger.info("  -v, --verbose\t\t\tOPTIONAL. Debug mode. Display detailed status information for each executed");
		logger.info("\t\t\t\tprocessing step. Without this option, only some core information is displayed.");
		logger.info();
		logger.info("  -vv, --ultraverbose\t\tOPTIONAL. Trace mode. Display extremely detailed status information for each");
		logger.info("\t\t\t\texecuted processing step. Displays even more information than -v | --verbose.");
		logger.info();
		logger.info("Licensed under CC BY-NC-ND 4.0 (https://creativecommons.org/licenses/by-nc-nd/4.0/)");
		logger.info();
	}
	
	/**
	 * Validates the target directory for anonymized heap dump files. If no directory is specified via the command-line
	 * parameter ({@code -d|--destination}), the application stores these files in the system's temporary directory.
	 * If a path is provided but does not yet exist, all required directories and subdirectories are created automatically.
	 *
	 * @throws IOException If the target directory cannot be validated, created, or accessed.
	 */
	private void validateOutputDirectory() throws IOException {
		
		Path destinationPath = params.getDestinationPath();
		
		if(destinationPath == null) {
			destinationPath = Files.createTempDirectory(null);
			params.setDestinationPath(destinationPath);
		}
		
		if(Files.notExists(destinationPath)) {
			Files.createDirectories(destinationPath);
		}
		
		if(Files.exists(destinationPath) && !Files.isDirectory(destinationPath)) {
			throw new IOException("Path exists, but points to a file: " + destinationPath.toAbsolutePath());
		}
	}
	
	/**
	 * Processes all provided heap dump files. If compression is enabled, the ZIP password is read once from the
	 * environment beforehand and wiped from memory afterwards.
	 */
	private void processHeapDumps() {

		final char[] zipPassword = params.isCompressionEnabled() ? readZipPassword() : null;
		try {
			processHeapDumps(zipPassword);
		}
		finally {
			if( zipPassword != null ) {
				Arrays.fill(zipPassword, '\0');
			}
		}
	}

	/**
	 * Processes all provided heap dump files and anonymizes them according to the specified anonymization level.
	 *
	 * @param zipPassword The password for AES-256 encryption of ZIP files, or {@code null} for no encryption.
	 */
    private void processHeapDumps(final char[] zipPassword) {

    	final String dateStamp = DATE_FORMATTER.format(new Date());
    	final AnonymizationLevel anonymizationLevel = params.getAnonymizationLevel();
    	final int bufferSize = params.getBufferSizeInBytes();
    	final boolean compressionEnabled = params.isCompressionEnabled();

    	int processedFilesCntr = 0;
		int processedHeapDumpsCntr = 0;
		int failedFilesCntr = 0;

		final List<File> heapDumpFiles = params.getHeapDumpFiles();
		if(heapDumpFiles != null && !heapDumpFiles.isEmpty()) {

			for (final File inHprofFile : heapDumpFiles) {

				processedFilesCntr++;

				logger.info("Processing file %d of %d...", processedFilesCntr, heapDumpFiles.size());
				logger.info();

				final String outHprofFileName = "anonymized_" + dateStamp + "_" + anonymizationLevel.name() + "_" + inHprofFile.getName();
				final String outFileName = compressionEnabled ? outHprofFileName + ZIP_FILE_EXTENSION : outHprofFileName;
				final File outHprofFile = new File(params.getDestinationPath().toFile(), outFileName);

				try (final HprofInputStream inStream = objFactory.createHprofInputStream(inHprofFile, bufferSize);
					 final HprofOutputStream outStream = createOutputStream(outHprofFile, outHprofFileName, bufferSize, inStream, zipPassword)) {

					final long startTime = System.currentTimeMillis();
					final long inHprofFileSize = inHprofFile.length();

					logger.info("Input file          : %s", inHprofFile.getAbsolutePath());
					logger.info("Input file ID       : %s", inStream.getFileId());
					logger.info("Input file size     : %s", formatFileSize(inHprofFileSize));
					logger.info("Destination file    : %s", outHprofFile.getAbsolutePath());
					logger.info("Anonymization level : %s", anonymizationLevel.name());
					logger.info("Compression         : %s", describeCompression(compressionEnabled, zipPassword));
					logger.info();

					// Process all records of the heap dump.
					final AnonymizerRecordProcessor processor = objFactory.createAnonymizerRecordProcessor(inStream, outStream);

					// UTF-8 names are only anonymized starting at MAXIMUM level; only then is the identifier classification
					// needed. It requires an additional pass over the whole file, since the UTF-8 string table precedes the
					// records referencing it. Afterwards, the same stream is reset for the regular pass.
					if (anonymizationLevel.isAtLeast(AnonymizationLevel.MAXIMUM)) {

						logger.info("Pre-scanning to classify identifiers...");
						processAllRecords(inStream, inHprofFileSize, processor::prescanDumpRecord);
						inStream.clear();
					}

					logger.info("Anonymizing...");
					final long recordCntr = processAllRecords(inStream, inHprofFileSize, processor::processDumpRecord);

					// Print status information on processed file.
					final long elapsedTime = System.currentTimeMillis() - startTime;
					final long bytesReadInTotal = inStream.getBytesReadInTotal();
					final long bytesAnonymizedInTotal = processor.getTotalBytesAnonymized();
					final byte anonymizedPercentage = BigDecimal.valueOf(((double) bytesAnonymizedInTotal / (double) bytesReadInTotal) * 100).setScale(0, RoundingMode.HALF_UP).byteValue();

					processedHeapDumpsCntr++;

					logger.info();
					logger.info("Finished processing heap dump file after %s.", formatDuration(elapsedTime));
					logger.info("%d record(s) processed, %d of %d byte(s) were anonymized [%s %%].",
							recordCntr, bytesAnonymizedInTotal, bytesReadInTotal, anonymizedPercentage);
					logger.info();
				} catch (Exception e) {
					failedFilesCntr++;
					logger.error("# ERROR: %s", inHprofFile.getAbsolutePath());
					logger.error("# Failed to process file: " + e.getMessage());
					deleteIncompleteOutputFile(outHprofFile);
					logger.error();
				}
			}
		} else {
			logger.info("No input files specified.");
			logger.info();
		}

		logger.info("----------------------------------------------------------------------------------");
    	logger.info(" %d file(s) processed in total: %d successful, %d failed.", processedFilesCntr,
				processedHeapDumpsCntr, failedFilesCntr);
		logger.info("----------------------------------------------------------------------------------");
    	logger.info();
    }

	/**
	 * Reads the ZIP password from the environment variable {@value #ZIP_PASSWORD_ENVIRONMENT_VARIABLE}.
	 *
	 * @return The password, or {@code null} if the variable is not set or empty, which disables encryption.
	 */
	private char[] readZipPassword()
	{
		final String password = environment.apply(ZIP_PASSWORD_ENVIRONMENT_VARIABLE);
		return (password == null || password.isEmpty()) ? null : password.toCharArray();
	}

	/**
	 * Creates the output stream for an anonymized heap dump: a plain HPROF file or, if compression is enabled, a ZIP
	 * file containing the heap dump as its single entry.
	 *
	 * @param outFile The destination file.
	 * @param entryName The name of the heap dump entry inside the ZIP file; only used if compression is enabled.
	 * @param bufferSize The size of the write buffer in bytes.
	 * @param inStream The heap dump being anonymized.
	 * @param zipPassword The password for AES-256 encryption of the ZIP file, or {@code null} for no encryption.
	 * @return A new heap dump output stream; the caller is responsible for closing it.
	 * @throws IOException If the destination file cannot be created or written to.
	 */
	private HprofOutputStream createOutputStream(final File outFile, final String entryName, final int bufferSize,
			final HprofInputStream inStream, final char[] zipPassword) throws IOException
	{
		if( params.isCompressionEnabled() ) {
			return objFactory.createCompressedHprofOutputStream(outFile, entryName, bufferSize, inStream, zipPassword);
		}
		return objFactory.createHprofOutputStream(outFile, bufferSize, inStream);
	}

	/**
	 * Describes the compression and encryption of the destination file for the status output. Never reveals the
	 * password.
	 *
	 * @param compressionEnabled Whether the heap dump is written into a ZIP file.
	 * @param zipPassword The password for AES-256 encryption, or {@code null} for no encryption.
	 * @return A short human-readable description.
	 */
	private static String describeCompression(final boolean compressionEnabled, final char[] zipPassword)
	{
		if( !compressionEnabled ) {
			return "none";
		}
		return zipPassword != null ? "ZIP (AES-256 encrypted)" : "ZIP (not encrypted)";
	}

	/**
	 * Deletes the destination file of a heap dump whose processing has failed, so that no incomplete or corrupt
	 * anonymized heap dump is left behind. Does nothing if the file has not been created yet. A failed deletion is
	 * reported but does not abort the processing of the remaining heap dumps.
	 *
	 * @param outHprofFile The destination file of the failed heap dump.
	 */
	private void deleteIncompleteOutputFile(final File outHprofFile)
	{
		try {
			if( Files.deleteIfExists(outHprofFile.toPath()) ) {
				logger.error("# Deleted incomplete destination file: %s", outHprofFile.getAbsolutePath());
			}
		}
		catch(IOException e) {
			logger.error("# Failed to delete incomplete destination file %s: %s", outHprofFile.getAbsolutePath(), e.getMessage());
		}
	}

	/**
	 * Reads all remaining records of the heap dump, passes each of them to the given handler and shows the progress
	 * meanwhile. The progress bar is updated after every read, including the final one at the end of the file, so
	 * that it always ends with the actual final state (100 % once the whole file has been read).
	 *
	 * @param inStream The heap dump to read from.
	 * @param fileSize The size of the heap dump file in bytes, which represents 100 %.
	 * @param handler The handler called for each record.
	 * @return The number of records read.
	 * @throws IOException If a record cannot be read or handled.
	 */
	private long processAllRecords(final HprofInputStream inStream, final long fileSize, final RecordHandler handler)
			throws IOException
	{
		long recordCount = 0L;

		try( final ProgressBar progressBar = objFactory.createProgressBar(logger, fileSize) ) {
			HprofRecord record = inStream.nextRecord();
			progressBar.update(inStream.getBytesReadInTotal());

			while( record != null ) {
				recordCount++;
				handler.handle(record);

				record = inStream.nextRecord();
				progressBar.update(inStream.getBytesReadInTotal());
			}
		}

		return recordCount;
	}

	/**
	 * Formats a file size as byte count and, from 1 KB on, additionally in the largest fitting unit (KB, MB or GB,
	 * each based on 1024), e.g. {@code "4294967296 byte(s) (4.00 GB)"}.
	 */
	static String formatFileSize(final long sizeInBytes)
	{
		final String[] units = {"KB", "MB", "GB"};

		if( sizeInBytes < 1024L ) {
			return String.format("%d byte(s)", sizeInBytes);
		}

		double size = sizeInBytes / 1024.0;
		int unitIndex = 0;
		while( size >= 1024.0 && unitIndex < units.length - 1 ) {
			size /= 1024.0;
			unitIndex++;
		}
		return String.format(Locale.ROOT, "%d byte(s) (%.2f %s)", sizeInBytes, size, units[unitIndex]);
	}

	/**
	 * Formats a duration as {@code hours:minutes:seconds.milliseconds}, e.g. {@code "01:02:03.045"}. Hours are not
	 * wrapped at 24, so longer durations show more than two hour digits if needed.
	 */
	static String formatDuration(final long durationInMillis)
	{
		final Duration duration = Duration.ofMillis(durationInMillis);
		return String.format("%02d:%02d:%02d.%03d",
				duration.toHours(), duration.toMinutesPart(), duration.toSecondsPart(), duration.toMillisPart());
	}
}
