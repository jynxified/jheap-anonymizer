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
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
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
import hack.jynxified.jheap_anonymizer.cli.ProgressBar;
import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.exception.ZipException;
import net.lingala.zip4j.model.FileHeader;
import net.lingala.zip4j.model.enums.AesKeyStrength;
import net.lingala.zip4j.model.enums.CompressionMethod;
import net.lingala.zip4j.model.enums.EncryptionMethod;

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

    /**
     * Tests of {@code createCompressedHprofOutputStream(...)}: ZIP structure, optional AES-256 encryption and
     * argument validation.
     */
    @Nested
    class CreateCompressedHprofOutputStreamTests {

        private static final String FILE_ID = "JAVA PROFILE 1.0.2";
        private static final String ENTRY_NAME = "output.hprof";
        private static final char[] PASSWORD = "test-password".toCharArray();

        /**
         * Writes an HPROF header (only) into a new ZIP file and returns that file.
         *
         * @param tempDir The directory in which the ZIP file is created.
         * @param password The ZIP password, or {@code null} for no encryption.
         * @return The completed ZIP file.
         */
        private File writeCompressedHeader(final Path tempDir, final char[] password) throws Exception {
            final File zipFile = tempDir.resolve("output.hprof.zip").toFile();
            when(hprofInputStreamMock.getFileId()).thenReturn(FILE_ID);
            when(hprofInputStreamMock.getIdentifierSize()).thenReturn(4);

            try (HprofOutputStream outStream = objectFactory.createCompressedHprofOutputStream(
                    zipFile, ENTRY_NAME, 8192, hprofInputStreamMock, password)) {
                outStream.writeInt(42);
            }
            return zipFile;
        }

        /**
         * Reads the content of the single entry of the given ZIP file.
         *
         * @param zipFile The ZIP file to read.
         * @param password The password, or {@code null} if the ZIP file is not encrypted.
         * @return The content of the entry.
         */
        private byte[] readSingleEntry(final File zipFile, final char[] password) throws IOException {
            try (ZipFile zip = new ZipFile(zipFile, password)) {
                final FileHeader header = zip.getFileHeaders().get(0);
                try (InputStream in = zip.getInputStream(header)) {
                    return in.readAllBytes();
                }
            }
        }

        @Test
        @DisplayName("Writes the heap dump as the single, unencrypted, deflated entry when no password is given")
        void shouldWriteUnencryptedSingleEntryWhenPasswordIsNull(@TempDir final Path tempDir) throws Exception {
            // Given / When
            final File zipFile = writeCompressedHeader(tempDir, null);

            // Then
            try (ZipFile zip = new ZipFile(zipFile)) {
                final List<FileHeader> headers = zip.getFileHeaders();
                assertThat(headers).singleElement().satisfies(header -> {
                    assertThat(header.getFileName()).isEqualTo(ENTRY_NAME);
                    assertThat(header.isEncrypted()).isFalse();
                    assertThat(header.getCompressionMethod()).isEqualTo(CompressionMethod.DEFLATE);
                });
            }
            assertThat(new String(readSingleEntry(zipFile, null), StandardCharsets.ISO_8859_1)).startsWith(FILE_ID + "\0");
        }

        @Test
        @DisplayName("Encrypts the entry with AES-256 when a password is given")
        void shouldEncryptEntryWithAes256WhenPasswordIsGiven(@TempDir final Path tempDir) throws Exception {
            // Given / When
            final File zipFile = writeCompressedHeader(tempDir, PASSWORD.clone());

            // Then
            try (ZipFile zip = new ZipFile(zipFile)) {
                final FileHeader header = zip.getFileHeaders().get(0);
                assertThat(header.isEncrypted()).isTrue();
                assertThat(header.getEncryptionMethod()).isEqualTo(EncryptionMethod.AES);
                assertThat(header.getAesExtraDataRecord().getAesKeyStrength()).isEqualTo(AesKeyStrength.KEY_STRENGTH_256);
            }
            assertThat(new String(readSingleEntry(zipFile, PASSWORD.clone()), StandardCharsets.ISO_8859_1))
                    .startsWith(FILE_ID + "\0");
        }

        @Test
        @DisplayName("Rejects reading the encrypted entry with a wrong password")
        void shouldFailToReadEntryWhenPasswordIsWrong(@TempDir final Path tempDir) throws Exception {
            // Given
            final File zipFile = writeCompressedHeader(tempDir, PASSWORD.clone());

            // When / Then
            assertThatThrownBy(() -> readSingleEntry(zipFile, "wrong-password".toCharArray()))
                    .isInstanceOf(ZipException.class);
        }

        @Test
        @DisplayName("Rejects an empty password")
        void shouldThrowIllegalArgumentExceptionWhenPasswordIsEmpty(@TempDir final Path tempDir) {
            // Given
            final File zipFile = tempDir.resolve("output.hprof.zip").toFile();

            // When / Then
            assertThatThrownBy(() -> objectFactory.createCompressedHprofOutputStream(
                    zipFile, ENTRY_NAME, 8192, hprofInputStreamMock, new char[0]))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("must not be empty");
            assertThat(zipFile).doesNotExist();
        }

        @Test
        @DisplayName("Rejects a null ZIP file")
        void shouldThrowNullPointerExceptionWhenZipFileIsNull() {
            // When / Then
            assertThatThrownBy(() -> objectFactory.createCompressedHprofOutputStream(
                    null, ENTRY_NAME, 8192, hprofInputStreamMock, null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("zipFile");
        }

        @Test
        @DisplayName("Rejects a null entry name")
        void shouldThrowNullPointerExceptionWhenEntryNameIsNull(@TempDir final Path tempDir) {
            // Given
            final File zipFile = tempDir.resolve("output.hprof.zip").toFile();

            // When / Then
            assertThatThrownBy(() -> objectFactory.createCompressedHprofOutputStream(
                    zipFile, null, 8192, hprofInputStreamMock, null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("entryName");
        }

        @Test
        @DisplayName("Rejects a null related input stream")
        void shouldThrowNullPointerExceptionWhenRelatedInStreamIsNull(@TempDir final Path tempDir) {
            // Given
            final File zipFile = tempDir.resolve("output.hprof.zip").toFile();

            // When / Then
            assertThatThrownBy(() -> objectFactory.createCompressedHprofOutputStream(
                    zipFile, ENTRY_NAME, 8192, null, null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("relatedInStream");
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

    /**
     * Tests for {@link ObjectFactory#createProgressBar(Logger, long)}.
     */
    @Nested
    class CreateProgressBarTests {

        /**
         * Creates a logger writing standard output into the given buffer.
         *
         * @param outBuffer The buffer receiving standard output.
         * @param verbose Whether verbose mode is active.
         * @return The new logger.
         */
        private Logger createLogger(final StringWriter outBuffer, final boolean verbose) {
            return new Logger(new PrintWriter(outBuffer, true), new PrintWriter(new StringWriter(), true), verbose, false);
        }

        /**
         * In verbose mode, the progress bar must not interleave with the detailed log lines.
         */
        @Test
        @DisplayName("Creates a silent progress bar when verbose mode is active")
        void shouldCreateSilentProgressBarWhenVerboseModeIsActive() {
            // Given
            final StringWriter outBuffer = new StringWriter();
            final Logger logger = createLogger(outBuffer, true);

            // When
            try (final ProgressBar progressBar = objectFactory.createProgressBar(logger, 100L)) {
                progressBar.update(100L);
            }

            // Then
            assertThat(outBuffer.toString()).isEmpty();
        }

        /**
         * Without a terminal (as in the forked test JVM), the progress is printed as plain lines.
         */
        @Test
        @DisplayName("Creates a plain progress bar when no terminal is attached")
        void shouldCreatePlainProgressBarWhenNoTerminalIsAttached() {
            // Given
            final StringWriter outBuffer = new StringWriter();
            final Logger logger = createLogger(outBuffer, false);

            // When
            try (final ProgressBar progressBar = objectFactory.createProgressBar(logger, 100L)) {
                progressBar.update(100L);
            }

            // Then
            assertThat(outBuffer.toString()).startsWith(" 100 % |").doesNotContain("\u001B", "\r");
        }

        /**
         * A missing logger is rejected.
         */
        @Test
        @DisplayName("Throws when the logger is null")
        void shouldThrowWhenLoggerIsNull() {
            // Given / When / Then
            assertThatThrownBy(() -> objectFactory.createProgressBar(null, 100L))
                    .isInstanceOf(NullPointerException.class);
        }
    }
}