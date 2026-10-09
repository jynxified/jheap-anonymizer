package hack.jynxified.jheap_anonymizer.cli;

import java.io.PrintWriter;

import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

@Command
public class OutputMixin {
	
    @Spec(Spec.Target.MIXEE)
    CommandSpec mixee;

    public PrintWriter out() { return mixee.commandLine().getOut(); }
    public PrintWriter err() { return mixee.commandLine().getErr(); }
}