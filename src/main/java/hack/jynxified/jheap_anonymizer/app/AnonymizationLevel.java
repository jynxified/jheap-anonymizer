package hack.jynxified.jheap_anonymizer.app;

public enum AnonymizationLevel {

	STANDARD,
	
	EXTENDED,
	
	MAXIMUM;
	
	public boolean isAtLeast(final AnonymizationLevel level) {
		return this.ordinal() >= level.ordinal();
	}
}
