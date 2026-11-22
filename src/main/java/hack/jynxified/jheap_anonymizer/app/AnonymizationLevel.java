package hack.jynxified.jheap_anonymizer.app;

/**
 * Enum containing all anonymization levels.
 */
public enum AnonymizationLevel {

	/**
	 * Anonymizes live data.
	 */
	STANDARD (1),

	/**
	 * Anonymizes live data, constants and static variable values.
	 */
	EXTENDED (2),

	/**
	 * Anonymizes live data, constants, static variable values, and all internal names and values.
	 */
	MAXIMUM (3);

	private final int rank;

	AnonymizationLevel(final int rank) {
		this.rank = rank;
	}

	public int getRank() {
		return rank;
	}

	/**
	 * Determines if this level meets or exceeds the specified {@link AnonymizationLevel}.
	 * <p>
	 * Note: Comparison relies on enum declaration order ({@link #ordinal()}),
	 * assuming levels are ordered from lowest to highest.
	 *
	 * @param level the required threshold level
	 * @return {@code true} if this level is at least {@code level}, {@code false} otherwise
	 */
	public boolean isAtLeast(final AnonymizationLevel level) {
		return this.getRank() >= level.getRank();
	}
}
