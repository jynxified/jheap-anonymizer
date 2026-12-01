package hack.jynxified.jheap_anonymizer.app;

import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.time.Duration;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.Callable;

import hack.jynxified.jheap_anonymizer.cli.Logger;
import hack.jynxified.jheap_anonymizer.cli.OutputMixin;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;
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
 * <li><code><strong>MAXIMUM</strong></code>: Anonymizes live data, constants, static variable values, and all internal names and values,
 * except JDK class names and the structure of array class names.</li>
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
	private static final int BUFFER_SIZE = 10 * 1024 * 1024; // 10 MiB
	private static final long PROGRESS_BAR_UPDATE_INTERVAL_NANOS = 1_000_000_000L; // At most one update per second.

	@Mixin
    private OutputMixin io;

	@Mixin
	private ParamsMixin params;
	
	@Option(names = {"-h", "--help"})
	private boolean showHelp;
	
	private ObjectFactory objFactory = null;
	private Logger logger = null;

	private boolean progressBarShown = false;
	private long lastProgressBarUpdateNanos = 0L;
	
	/**
	 * The main entry point for the application. Initializes and executes the {@link JHeapAnonymizerApplication}
	 * command-line interface with the provided arguments and terminates the JVM with the resulting exit code.
	 *
	 * @param args The command-line arguments passed to the application.
	 */
	public static void main(final String[] args)
    {
		Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.print("\033[?25h");
        }));
		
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
			io.err().println("Execution has failed: " + e.getMessage());
			e.printStackTrace(io.err());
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
	 * Processes all provided heap dump files and anonymizes them according to the specified anonymization level.
	 */
    private void processHeapDumps() {

    	final String dateStamp = DATE_FORMATTER.format(new Date());
    	final AnonymizationLevel anonymizationLevel = params.getAnonymizationLevel();
    	
    	int inHprofCntr = 0;
    	
    	for(final File inHprofFile : params.getHeapDumpFiles()) {
    		
    		inHprofCntr++;
    		
    		logger.info("Processing file %d of %d...", inHprofCntr, params.getHeapDumpFiles().size());
    		logger.info();
    		
    		final String outHprofFileName = "anonymized_" + dateStamp + "_" + anonymizationLevel.name() + "_" + inHprofFile.getName();
	    	final File outHprofFile = new File(params.getDestinationPath().toFile(), outHprofFileName);
	
	    	try(final HprofInputStream inStream = objFactory.createHprofInputStream(inHprofFile, BUFFER_SIZE);
	    		final HprofOutputStream outStream = objFactory.createHprofOutputStream(outHprofFile, BUFFER_SIZE, inStream)) {
	
	    		final long startTime = System.currentTimeMillis();
	    		
	    		logger.info("Input file          : %s", inHprofFile.getAbsolutePath());
	    		logger.info("Input file ID       : %s", inStream.getFileId());
	    		logger.info("Input file size     : %s", formatFileSize(inHprofFile.length()));
	    		logger.info("Destination file    : %s", outHprofFile.getAbsolutePath());
	    		logger.info("Anonymization level : %s", anonymizationLevel.name());
	    		logger.info();
	
	    		// Process all records of the heap dump.
	    		final AnonymizerRecordProcessor processor = objFactory.createAnonymizerRecordProcessor(inStream, outStream);

	    		// UTF-8 names are only anonymized starting at MAXIMUM level; only then is the identifier classification
	    		// needed. It requires an additional pass over the whole file, since the UTF-8 string table precedes the
	    		// records referencing it. Afterwards, the same stream is reset for the regular pass.
	    		if (anonymizationLevel.isAtLeast(AnonymizationLevel.MAXIMUM)) {

	    			logger.info("Pre-scanning heap dump to classify identifiers...");

	    			while(true) {

	    				final HprofRecord record = inStream.nextRecord();
	    				if( record == null ) {
	    					finishProgressBar(inStream.getBytesReadInTotal(), inHprofFile);
	    					break;
	    				}

	    				showProgressBar(inStream.getBytesReadInTotal(), inHprofFile);

	    				processor.prescanDumpRecord(record);
	    			}

	    			inStream.clear();
	    		}

	    		long recordCntr = 0;

				logger.info("Anonymizing heap dump...");

	    		while(true) {

	    			final HprofRecord record = inStream.nextRecord();
	    			if( record == null ) {
	    				finishProgressBar(inStream.getBytesReadInTotal(), inHprofFile);
	    				break;
	    			}

	        		recordCntr++;

					showProgressBar(inStream.getBytesReadInTotal(), inHprofFile);

	        		processor.processDumpRecord(record);
	    		}
	    		
	    		// Print status information on processed file.
	    		final long elapsedTime = System.currentTimeMillis() - startTime;
	    		final long bytesReadInTotal = inStream.getBytesReadInTotal();
	    		final long bytesAnonymizedInTotal = processor.getTotalBytesAnonymized();
	    		final byte anonymizedPercentage = BigDecimal.valueOf(((double) bytesAnonymizedInTotal / (double) bytesReadInTotal) * 100).setScale(0, RoundingMode.HALF_UP).byteValue();
	    		
	    		logger.info();
	    		logger.info("Finished processing heap dump file after %s.", formatDuration(elapsedTime));
	    		logger.info("%d record(s) processed, %d of %d byte(s) were anonymized [%s %%].", 
	    				recordCntr, bytesAnonymizedInTotal, bytesReadInTotal, anonymizedPercentage);
	    		logger.info();
	    	}
	    	catch(Exception e) {
	    		logger.error("Failed to process heap dump file: " + e.getMessage());
	    		e.printStackTrace(io.err());
	    	}
    	}
    	
    	logger.info("%d heap dump(s) processed in total.", inHprofCntr);
    	logger.info();
    }

	/**
	 * Shows the progress bar, but redraws it at most once per {@link #PROGRESS_BAR_UPDATE_INTERVAL_NANOS}, since this
	 * method is called once per record. The first call of a progress bar is always drawn; the final state is drawn by
	 * {@link #finishProgressBar(long, File)}.
	 */
	private void showProgressBar(final long currentValue, final File inHprofFile)
	{
		if( params.isVerboseMode() || params.isUltraVerboseMode() ) {
			return;
		}

		final long now = System.nanoTime();
		if( progressBarShown && (now - lastProgressBarUpdateNanos) < PROGRESS_BAR_UPDATE_INTERVAL_NANOS ) {
			return;
		}

		drawProgressBar(currentValue, inHprofFile);
		progressBarShown = true;
		lastProgressBarUpdateNanos = now;
	}

	/**
	 * Completes a progress bar shown via {@link #showProgressBar(long, File)}: draws the final state regardless of the
	 * update interval (i.e. 100 % once the whole file has been read), reactivates the cursor and moves to the next
	 * line, so that a subsequent progress bar does not overwrite (and partially leave behind) the previous one.
	 */
	private void finishProgressBar(final long currentValue, final File inHprofFile)
	{
		if( !params.isVerboseMode() && !params.isUltraVerboseMode() ) {
			drawProgressBar(currentValue, inHprofFile);
			logger.status("\033[?25h\n"); // Reactivate cursor...
		}
		progressBarShown = false;
	}

	private void drawProgressBar(final long currentValue, final File inHprofFile)
	{
		final byte processedPercentage = BigDecimal.valueOf(((double) currentValue / (double) inHprofFile.length()) * 100).setScale(0, RoundingMode.HALF_UP).byteValue();
		logger.status(" \033[?25l%3d %% |%s|\r", processedPercentage, "=".repeat(processedPercentage)); // Progress bar with deactivated cursor.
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
