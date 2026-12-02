package hack.jynxified.jheap_anonymizer.cli;

import java.io.Console;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/**
 * Detects whether the application runs in an interactive terminal, independent of the Java runtime version.
 * <p>Up to JDK 21, {@link System#console()} returns {@code null} as soon as standard input or output is redirected.
 * Starting with JDK 22, it returns a console in this case as well, and only {@code Console.isTerminal()} (added in
 * JDK 22) tells whether a terminal is attached. Since the project is compiled for Java 17, that method is invoked
 * reflectively if it exists.</p>
 */
public final class TerminalDetector
{
	/** Name of the method {@code Console.isTerminal()}, available starting with JDK 22. */
	private static final String IS_TERMINAL_METHOD = "isTerminal";

	/**
	 * Prevents instantiation of this utility class.
	 */
	private TerminalDetector()
	{
	}

	/**
	 * Checks whether the standard output of this JVM is attached to an interactive terminal.
	 *
	 * @return {@code true} if an interactive terminal is attached, otherwise {@code false}.
	 */
	public static boolean isInteractiveTerminal()
	{
		return isTerminal(System.console());
	}

	/**
	 * Checks whether the given console represents an interactive terminal.
	 *
	 * @param console The console as returned by {@link System#console()}; may be {@code null}.
	 * @return {@code false} if {@code console} is {@code null}; otherwise the result of {@code Console.isTerminal()}
	 *         if available (JDK 22+), or {@code true} on older runtimes, where a console only exists for terminals.
	 *         If {@code isTerminal()} exists but cannot be invoked, {@code false} is returned as safe default, since
	 *         plain output never garbles a terminal, whereas escape sequences do garble redirected output.
	 */
	static boolean isTerminal(final Console console)
	{
		if( console == null ) {
			return false;
		}

		final Method isTerminalMethod;
		try {
			isTerminalMethod = Console.class.getMethod(IS_TERMINAL_METHOD);
		} catch( final NoSuchMethodException e ) {
			return true;
		}

		try {
			return Boolean.TRUE.equals(isTerminalMethod.invoke(console));
		} catch( final IllegalAccessException | InvocationTargetException e ) {
			return false;
		}
	}
}
