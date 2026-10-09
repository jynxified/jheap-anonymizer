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
	
	public AnonymizerRecordProcessor createAnonymizerRecordProcessor(
			final HprofInputStream inStream, 
			final HprofOutputStream outStream)
					throws IOException {
		return new AnonymizerRecordProcessor(inStream, outStream);
	}
}
