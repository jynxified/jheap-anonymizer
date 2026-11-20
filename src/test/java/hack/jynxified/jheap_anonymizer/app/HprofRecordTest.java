package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class HprofRecordTest {

    @Mock
    private RecordType recordTypeMock;

    @Nested
    class ConstructorAndGetterTests {

        @Test
        void shouldStoreAndReturnRecordType() {
            final HprofRecord record = new HprofRecord(recordTypeMock, 10, 20L);

            assertThat(record.getRecordType()).isSameAs(recordTypeMock);
        }

        @Test
        void shouldStoreAndReturnBodySize() {
            final HprofRecord record = new HprofRecord(recordTypeMock, 10, 20L);

            assertThat(record.getBodySize()).isEqualTo(10);
        }

        @Test
        void shouldStoreAndReturnStartPos() {
            final HprofRecord record = new HprofRecord(recordTypeMock, 10, 20L);

            assertThat(record.getStartPos()).isEqualTo(20L);
        }

        @Test
        void shouldWorkWithRealEnumRecordType() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 50, 1000L);

            assertThat(record.getRecordType()).isEqualTo(TopLevelRecordType.HPROF_UTF8);
            assertThat(record.getBodySize()).isEqualTo(50);
            assertThat(record.getStartPos()).isEqualTo(1000L);
        }

        @Test
        void shouldAllowZeroBodySizeForSubLevelRecordsWithoutHeaderFields() {
            final HprofRecord record = new HprofRecord(SubLevelRecordType.HPROF_GC_CLASS_DUMP, 0, 0L);

            assertThat(record.getBodySize()).isZero();
        }
    }

    @Nested
    class ConstructorBadCaseTests {

        @Test
        void shouldAllowNullRecordTypeWithoutValidation() {
            final HprofRecord record = new HprofRecord(null, 0, 0L);

            assertThat(record.getRecordType()).isNull();
        }

        @Test
        void shouldAllowNegativeBodySizeWithoutValidation() {
            final HprofRecord record = new HprofRecord(recordTypeMock, -1, 0L);

            assertThat(record.getBodySize()).isEqualTo(-1);
        }

        @Test
        void shouldAllowNegativeStartPosWithoutValidation() {
            final HprofRecord record = new HprofRecord(recordTypeMock, 0, -1L);

            assertThat(record.getStartPos()).isEqualTo(-1L);
        }
    }

    @Nested
    class IsSubRecordGoodCaseTests {

        @Test
        void shouldReturnTrueWhenRecordTypeIsSubRecord() {
            when(recordTypeMock.isSubRecord()).thenReturn(true);
            final HprofRecord record = new HprofRecord(recordTypeMock, 0, 0L);

            assertThat(record.isSubRecord()).isTrue();
        }

        @Test
        void shouldReturnFalseWhenRecordTypeIsNotSubRecord() {
            when(recordTypeMock.isSubRecord()).thenReturn(false);
            final HprofRecord record = new HprofRecord(recordTypeMock, 0, 0L);

            assertThat(record.isSubRecord()).isFalse();
        }

        @Test
        void shouldDelegateIsSubRecordCallToRecordTypeExactlyOnce() {
            when(recordTypeMock.isSubRecord()).thenReturn(true);
            final HprofRecord record = new HprofRecord(recordTypeMock, 0, 0L);

            record.isSubRecord();

            verify(recordTypeMock, times(1)).isSubRecord();
        }

        @Test
        void shouldReturnCorrectValuesForRealTopLevelAndSubLevelEnumConstants() {
            final HprofRecord topLevelRecord = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);
            final HprofRecord subLevelRecord = new HprofRecord(SubLevelRecordType.HPROF_GC_CLASS_DUMP, 0, 0L);

            assertThat(topLevelRecord.isSubRecord()).isFalse();
            assertThat(subLevelRecord.isSubRecord()).isTrue();
        }
    }

    @Nested
    class IsSubRecordBadCaseTests {

        @Test
        void shouldThrowNullPointerExceptionWhenRecordTypeIsNull() {
            final HprofRecord record = new HprofRecord(null, 0, 0L);

            assertThatThrownBy(record::isSubRecord)
                    .isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class IsTypeGoodCaseTests {

        @Test
        void shouldReturnTrueWhenSingleProvidedTypeMatches() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);

            assertThat(record.isType(TopLevelRecordType.HPROF_UTF8)).isTrue();
        }

        @Test
        void shouldReturnTrueWhenMatchIsFirstOfMultipleProvidedTypes() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);

            assertThat(record.isType(
                    TopLevelRecordType.HPROF_UTF8, TopLevelRecordType.HPROF_TRACE, TopLevelRecordType.HPROF_FRAME))
                    .isTrue();
        }

        @Test
        void shouldReturnTrueWhenMatchIsLastOfMultipleProvidedTypes() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);

            assertThat(record.isType(
                    TopLevelRecordType.HPROF_TRACE, TopLevelRecordType.HPROF_FRAME, TopLevelRecordType.HPROF_UTF8))
                    .isTrue();
        }
    }

    @Nested
    class IsTypeBadCaseTests {

        @Test
        void shouldReturnFalseWhenNoProvidedTypeMatches() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);

            assertThat(record.isType(TopLevelRecordType.HPROF_TRACE, TopLevelRecordType.HPROF_FRAME)).isFalse();
        }

        @Test
        void shouldReturnFalseWhenNoTypesAreProvided() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);

            assertThat(record.isType()).isFalse();
        }

        @Test
        void shouldReturnFalseWhenProvidedTypesContainOnlyNonMatchingAndNullElements() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);

            assertThat(record.isType(TopLevelRecordType.HPROF_TRACE, null)).isFalse();
        }

        @Test
        void shouldThrowNullPointerExceptionWhenRecordTypesArrayItselfIsNull() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 0, 0L);

            assertThatThrownBy(() -> record.isType((RecordType[]) null))
                    .isInstanceOf(NullPointerException.class);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenRecordTypeFieldIsNull() {
            final HprofRecord record = new HprofRecord(null, 0, 0L);

            assertThatThrownBy(() -> record.isType(TopLevelRecordType.HPROF_UTF8))
                    .isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class ToStringTests {

        @Test
        void shouldContainAllFieldsInReadableFormatUsingRealEnumConstant() {
            final HprofRecord record = new HprofRecord(TopLevelRecordType.HPROF_UTF8, 100, 200L);

            assertThat(record.toString())
                    .isEqualTo("HprofRecord [recordType=HPROF_UTF8, bodySize=100, startPos=200]");
        }

        @Test
        void shouldRenderNullRecordTypeAsNullWithoutThrowing() {
            final HprofRecord record = new HprofRecord(null, 5, 10L);

            assertThat(record.toString())
                    .isEqualTo("HprofRecord [recordType=null, bodySize=5, startPos=10]");
        }
    }
}
