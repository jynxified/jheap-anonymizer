package hack.jynxified.jheap_anonymizer.ioc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import hack.jynxified.jheap_anonymizer.app.AnonymizationLevel;
import hack.jynxified.jheap_anonymizer.app.AnonymizerRecordProcessor;
import hack.jynxified.jheap_anonymizer.app.HprofInputStream;
import hack.jynxified.jheap_anonymizer.app.HprofOutputStream;
import hack.jynxified.jheap_anonymizer.cli.Logger;
import hack.jynxified.jheap_anonymizer.cli.OutputMixin;
import hack.jynxified.jheap_anonymizer.cli.ParamsMixin;

@ExtendWith(MockitoExtension.class)
class ObjectFactoryTest {

    private final ObjectFactory objectFactory = new ObjectFactory();

    @Mock
    private OutputMixin outputMixinMock;

    @Mock
    private ParamsMixin paramsMixinMock;

    @Mock
    private PrintWriter printWriterOutMock;

    @Mock
    private PrintWriter printWriterErrMock;

    @Mock
    private HprofInputStream hprofInputStreamMock;

    @Mock
    private HprofOutputStream hprofOutputStreamMock;

    @Nested
    class CreateLoggerTests {

        @Test
        void shouldCreateLoggerWithValuesFromMixins() {
            when(outputMixinMock.out()).thenReturn(printWriterOutMock);
            when(outputMixinMock.err()).thenReturn(printWriterErrMock);
            when(paramsMixinMock.isVerboseMode()).thenReturn(true);
            when(paramsMixinMock.isUltraVerboseMode()).thenReturn(false);

            final Logger logger = objectFactory.createLogger(outputMixinMock, paramsMixinMock);

            assertThat(logger).isNotNull();
            assertThat(logger.isVerboseMode()).isTrue();
            assertThat(logger.isUltraVerboseMode()).isFalse();

            verify(outputMixinMock).out();
            verify(outputMixinMock).err();
            verify(paramsMixinMock).isVerboseMode();
            verify(paramsMixinMock).isUltraVerboseMode();
        }

        @Test
        void shouldThrowNullPointerExceptionWhenOutputMixinIsNull() {
            assertThatThrownBy(() -> objectFactory.createLogger(null, paramsMixinMock))
                    .isInstanceOf(NullPointerException.class);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenParamsMixinIsNull() {
            when(outputMixinMock.out()).thenReturn(printWriterOutMock);
            when(outputMixinMock.err()).thenReturn(printWriterErrMock);

            assertThatThrownBy(() -> objectFactory.createLogger(outputMixinMock, null))
                    .isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class CreateHprofInputStreamTests {

        @Test
        void shouldCreateHprofInputStreamSuccessfully(@TempDir Path tempDir) throws IOException {
        	final File tempFile = tempDir.resolve("test.hprof").toFile();
            assertThat(tempFile.createNewFile()).isTrue();

            try (final FileOutputStream fos = new FileOutputStream(tempFile)) {
                fos.write("JAVA PROFILE 1.0.2\0".getBytes(StandardCharsets.UTF_8)); // Datei-ID + Nullbyte
                fos.write(new byte[]{0, 0, 0, 8});                                  // Identifier-Größe = 8
                fos.write(new byte[8]);                                             // Timestamp (Hi/Lo)
            }

            final HprofInputStream inStream = objectFactory.createHprofInputStream(tempFile, 8192);

            assertThat(inStream).isNotNull();
        }

        @Test
        void shouldThrowFileNotFoundExceptionWhenFileDoesNotExist(@TempDir Path tempDir) {
        	final File nonExistentFile = tempDir.resolve("missing.hprof").toFile();

            assertThatThrownBy(() -> objectFactory.createHprofInputStream(nonExistentFile, 8192))
                    .isInstanceOf(FileNotFoundException.class);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenFileIsNull() {
            assertThatThrownBy(() -> objectFactory.createHprofInputStream(null, 8192))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("file");
        }
    }

    @Nested
    class CreateHprofOutputStreamTests {

        @Test
        void shouldCreateHprofOutputStreamSuccessfully(@TempDir Path tempDir) throws IOException {
        	final File tempFile = tempDir.resolve("output.hprof").toFile();
            when(hprofInputStreamMock.getFileId()).thenReturn("1001");
            when(hprofInputStreamMock.getIdentifierSize()).thenReturn(8);

            final HprofOutputStream outStream = objectFactory.createHprofOutputStream(tempFile, 8192, hprofInputStreamMock);

            assertThat(outStream).isNotNull();
            verify(hprofInputStreamMock).getFileId();
            verify(hprofInputStreamMock).getIdentifierSize();
        }

        @Test
        void shouldThrowNullPointerExceptionWhenFileIsNull() {
            assertThatThrownBy(() -> objectFactory.createHprofOutputStream(null, 8192, hprofInputStreamMock))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("file");
        }

        @Test
        void shouldThrowNullPointerExceptionWhenRelatedInStreamIsNull(@TempDir Path tempDir) {
        	final File tempFile = tempDir.resolve("output.hprof").toFile();

            assertThatThrownBy(() -> objectFactory.createHprofOutputStream(tempFile, 8192, null))
                    .isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class CreateAnonymizerRecordProcessorTests {

        @Test
        void shouldCreateAnonymizerRecordProcessorSuccessfully() throws IOException {
        	
        	final Logger logger = mock(Logger.class);
        	final ParamsMixin paramsMixin = mock(ParamsMixin.class);

        	when(paramsMixin.getAnonymizationLevel()).thenReturn(AnonymizationLevel.STANDARD);

        	ObjectRegistrar.register(logger, paramsMixin);

        	final AnonymizerRecordProcessor processor = objectFactory.createAnonymizerRecordProcessor(
                    hprofInputStreamMock, 
                    hprofOutputStreamMock
            );

            assertThat(processor).isNotNull();
        }
    }
}