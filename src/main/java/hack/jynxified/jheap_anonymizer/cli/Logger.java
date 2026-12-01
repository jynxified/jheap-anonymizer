package hack.jynxified.jheap_anonymizer.cli;

import java.io.PrintWriter;
import java.util.Objects;

public class Logger {

	private final PrintWriter out;
	private final PrintWriter err;
	private final boolean isVerboseMode;
	private final boolean isUltraVerboseMode;
	
	public Logger(final PrintWriter out, final PrintWriter err, final boolean isVerboseMode, final boolean isUltraVerboseMode) {
		this.out = Objects.requireNonNull(out, "out is null");
		this.err = Objects.requireNonNull(err, "err is null");
		this.isVerboseMode = isVerboseMode;
		this.isUltraVerboseMode = isUltraVerboseMode;
	}
	
	public void status(final String message, final Object ... objects) {
		out.print(String.format(message, objects));
		out.flush(); // print() does not trigger auto-flush; without this, status lines (e.g. a progress bar) stay buffered.
	}
	
	public void info(final String message, final Object ... objects) {
		out.println(String.format(message, objects));
	}
	
	public void info() {
		out.println();
	}
	
	public void error(final String message, final Object ... objects) {
		err.println(String.format(message, objects));
	}

	public void error() {
		err.println();
	}

	public void debug(final String message, final Object ... objects) {
		if(isVerboseMode || isUltraVerboseMode) {
			out.println(String.format(message, objects));
		}
	}

	public void debug() {
		if(isVerboseMode || isUltraVerboseMode) {
			out.println();
		}
	}

	public void trace(final String message, final Object ... objects) {
		if(isUltraVerboseMode) {
			out.println(String.format(message, objects));
		}
	}
	
	public void trace() {
		if(isUltraVerboseMode) {
			out.println();
		}
	}
	
	public boolean isVerboseMode() {
		return isVerboseMode;
	}
	
	public boolean isUltraVerboseMode() {
		return isUltraVerboseMode;
	}
}
