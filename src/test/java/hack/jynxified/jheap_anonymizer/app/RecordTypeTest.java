package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * Since {@link RecordType} is a pure interface without any default behavior, it cannot be exercised on its
 * own. Instead, this test class verifies the general contract any implementation (real or mocked) is expected
 * to fulfill, and cross-checks the two real enum implementations {@link TopLevelRecordType} and
 * {@link SubLevelRecordType} against each other.
 */
@ExtendWith(MockitoExtension.class)
class RecordTypeTest {

    @Mock
    private RecordType recordTypeMock;

    @Nested
    class MockImplementationGoodCaseTests {

        @Test
        void shouldReturnStubbedTag() {
            when(recordTypeMock.getTag()).thenReturn((byte) 0x42);

            assertThat(recordTypeMock.getTag()).isEqualTo((byte) 0x42);
        }

        @Test
        void shouldReturnStubbedName() {
            when(recordTypeMock.name()).thenReturn("CUSTOM_TYPE");

            assertThat(recordTypeMock.name()).isEqualTo("CUSTOM_TYPE");
        }

        @Test
        void shouldReturnStubbedIsSubRecordValue() {
            when(recordTypeMock.isSubRecord()).thenReturn(true);

            assertThat(recordTypeMock.isSubRecord()).isTrue();
        }

        @Test
        void shouldDelegateEachInterfaceMethodCallExactlyOnce() {
            when(recordTypeMock.getTag()).thenReturn((byte) 1);

            recordTypeMock.getTag();

            verify(recordTypeMock).getTag();
        }
    }

    @Nested
    class MockImplementationBadCaseTests {

        @Test
        void shouldReturnDefaultFalseForUnstubbedIsSubRecord() {
            assertThat(recordTypeMock.isSubRecord()).isFalse();
        }

        @Test
        void shouldReturnDefaultZeroTagForUnstubbedGetTag() {
            assertThat(recordTypeMock.getTag()).isEqualTo((byte) 0);
        }

        @Test
        void shouldReturnDefaultNullNameForUnstubbedName() {
            assertThat(recordTypeMock.name()).isNull();
        }
    }

    @Nested
    class TopLevelRecordTypeContractTests {

        @Test
        void shouldSatisfyRecordTypeInterfaceContractForEveryConstant() {
            for (final TopLevelRecordType recordType : TopLevelRecordType.values()) {
                final RecordType asInterface = recordType;

                assertThat(asInterface.isSubRecord()).isFalse();
                assertThat(asInterface.getTag()).isEqualTo(recordType.getTag());
                assertThat(asInterface.name()).isEqualTo(recordType.name());
            }
        }
    }

    @Nested
    class SubLevelRecordTypeContractTests {

        @Test
        void shouldSatisfyRecordTypeInterfaceContractForEveryConstant() {
            for (final SubLevelRecordType recordType : SubLevelRecordType.values()) {
                final RecordType asInterface = recordType;

                assertThat(asInterface.isSubRecord()).isTrue();
                assertThat(asInterface.getTag()).isEqualTo(recordType.getTag());
                assertThat(asInterface.name()).isEqualTo(recordType.name());
            }
        }
    }

    @Nested
    class CrossImplementationContractTests {

        @Test
        void shouldDisagreeOnIsSubRecordForTheirRespectiveUnknownConstants() {
            final RecordType topLevelUnknown = TopLevelRecordType.UNKNOWN;
            final RecordType subLevelUnknown = SubLevelRecordType.UNKNOWN;

            assertThat(topLevelUnknown.isSubRecord()).isFalse();
            assertThat(subLevelUnknown.isSubRecord()).isTrue();
        }

        @Test
        void shouldShareTheSameTagNamespaceAcrossUnrelatedImplementationsWithoutBeingEqual() {
            // Both UNKNOWN constants use tag 0x00, since RecordType does not enforce a global, cross-implementation
            // tag namespace -- only uniqueness within a single enum is guaranteed.
            final RecordType topLevelUnknown = TopLevelRecordType.UNKNOWN;
            final RecordType subLevelUnknown = SubLevelRecordType.UNKNOWN;

            assertThat(topLevelUnknown.getTag()).isEqualTo(subLevelUnknown.getTag());
            assertThat(topLevelUnknown).isNotEqualTo(subLevelUnknown);
        }

        @Test
        void shouldAllowDifferentImplementationsToReuseTheSameTagForDifferentSemantics() {
            // TopLevelRecordType.HPROF_UTF8 (0x01) and SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL (0x01) share
            // a tag value, but are distinguished by the surrounding parsing context (sub-record area or not),
            // not by RecordType itself.
            final RecordType topLevel = TopLevelRecordType.HPROF_UTF8;
            final RecordType subLevel = SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL;

            assertThat(topLevel.getTag()).isEqualTo(subLevel.getTag());
            assertThat(topLevel.isSubRecord()).isNotEqualTo(subLevel.isSubRecord());
        }
    }
}
