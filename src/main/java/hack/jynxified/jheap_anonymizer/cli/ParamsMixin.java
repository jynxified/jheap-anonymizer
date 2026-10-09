package hack.jynxified.jheap_anonymizer.cli;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

import hack.jynxified.jheap_anonymizer.app.AnonymizationLevel;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

@Command
public class ParamsMixin {

	@Spec(Spec.Target.MIXEE)
    CommandSpec mixee;
	
	@Option(names = {"-a", "--anonymization"}, defaultValue = "STANDARD")
	private AnonymizationLevel anonymizationLevel;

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
		return "ParamsMixin [mixee=" + mixee + ", anonymizationLevel=" + anonymizationLevel + ", destinationPath="
				+ destinationPath + ", verboseMode=" + verboseMode + ", ultraVerboseMode=" + ultraVerboseMode
				+ ", heapDumpFiles=" + heapDumpFiles + "]";
	}
}
