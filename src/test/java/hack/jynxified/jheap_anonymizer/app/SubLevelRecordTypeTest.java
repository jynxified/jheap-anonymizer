package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class SubLevelRecordTypeTest {

    @Nested
    class GetTagGoodCaseTests {

        @ParameterizedTest(name = "{0} -> tag={1}")
        @CsvSource({
                "UNKNOWN,                   0",
                "HPROF_GC_ROOT_UNKNOWN,     -1",  // 0xFF
                "HPROF_GC_ROOT_JNI_GLOBAL,   1",
                "HPROF_GC_ROOT_JNI_LOCAL,    2",
                "HPROF_GC_ROOT_JAVA_FRAME,   3",
                "HPROF_GC_ROOT_NATIVE_STACK, 4",
                "HPROF_GC_ROOT_STICKY_CLASS, 5",
                "HPROF_GC_ROOT_THREAD_BLOCK, 6",
                "HPROF_GC_ROOT_MONITOR_USED, 7",
                "HPROF_GC_ROOT_THREAD_OBJ,   8",
                "HPROF_GC_CLASS_DUMP,       32",
                "HPROF_GC_INSTANCE_DUMP,    33",
                "HPROF_GC_OBJ_ARRAY_DUMP,   34",
                "HPROF_GC_PRIM_ARRAY_DUMP,  35"
        })
        void shouldReturnCorrectTagForEnumConstant(final SubLevelRecordType recordType, final byte expectedTag) {
            assertThat(recordType.getTag()).isEqualTo(expectedTag);
        }
    }

    @Nested
    class IsSubRecordTests {

        @ParameterizedTest(name = "{0} -> isSubRecord=true")
        @CsvSource({
                "UNKNOWN", "HPROF_GC_ROOT_UNKNOWN", "HPROF_GC_CLASS_DUMP", "HPROF_GC_INSTANCE_DUMP",
                "HPROF_GC_OBJ_ARRAY_DUMP", "HPROF_GC_PRIM_ARRAY_DUMP"
        })
        void shouldAlwaysReturnTrueForEveryConstant(final SubLevelRecordType recordType) {
            assertThat(recordType.isSubRecord()).isTrue();
        }

        @Test
        void shouldReturnTrueForEveryDeclaredConstantWithoutException() {
            for (final SubLevelRecordType recordType : SubLevelRecordType.values()) {
                assertThat(recordType.isSubRecord()).isTrue();
            }
        }
    }

    @Nested
    class GetEnumOfGoodCaseTests {

        @ParameterizedTest(name = "tag={0} -> {1}")
        @CsvSource({
                "0,   UNKNOWN",
                "-1,  HPROF_GC_ROOT_UNKNOWN",
                "32,  HPROF_GC_CLASS_DUMP",
                "35,  HPROF_GC_PRIM_ARRAY_DUMP"
        })
        void shouldReturnMatchingEnumConstantForKnownTag(final byte tag, final SubLevelRecordType expected) {
            assertThat(SubLevelRecordType.getEnumOf(tag)).isEqualTo(expected);
        }

        @Test
        void shouldResolveEveryDeclaredConstantByItsOwnTag() {
            for (final SubLevelRecordType recordType : SubLevelRecordType.values()) {
                assertThat(SubLevelRecordType.getEnumOf(recordType.getTag())).isEqualTo(recordType);
            }
        }
    }

    @Nested
    class GetEnumOfBadCaseTests {

        @ParameterizedTest(name = "tag={0} -> UNKNOWN")
        @CsvSource({
                "9",   // 0x09, not used by any sub-level constant
                "31",  // 0x1F
                "36",  // 0x24
                "12",  // 0x0C, used only by TopLevelRecordType.HPROF_HEAP_DUMP
                "127"  // 0x7F
        })
        void shouldReturnUnknownForUnrecognizedTag(final byte tag) {
            assertThat(SubLevelRecordType.getEnumOf(tag)).isEqualTo(SubLevelRecordType.UNKNOWN);
        }
    }

    @Nested
    class EnumContractTests {

        @Test
        void shouldContainAllExpectedEnumValuesInCorrectOrder() {
            assertThat(SubLevelRecordType.values()).containsExactly(
                    SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN,
                    SubLevelRecordType.HPROF_GC_ROOT_JNI_GLOBAL,
                    SubLevelRecordType.HPROF_GC_ROOT_JNI_LOCAL,
                    SubLevelRecordType.HPROF_GC_ROOT_JAVA_FRAME,
                    SubLevelRecordType.HPROF_GC_ROOT_NATIVE_STACK,
                    SubLevelRecordType.HPROF_GC_ROOT_STICKY_CLASS,
                    SubLevelRecordType.HPROF_GC_ROOT_THREAD_BLOCK,
                    SubLevelRecordType.HPROF_GC_ROOT_MONITOR_USED,
                    SubLevelRecordType.HPROF_GC_ROOT_THREAD_OBJ,
                    SubLevelRecordType.HPROF_GC_CLASS_DUMP,
                    SubLevelRecordType.HPROF_GC_INSTANCE_DUMP,
                    SubLevelRecordType.HPROF_GC_OBJ_ARRAY_DUMP,
                    SubLevelRecordType.HPROF_GC_PRIM_ARRAY_DUMP,
                    SubLevelRecordType.UNKNOWN
            );
        }

        @Test
        void shouldValueOfReturnCorrectEnumConstant() {
            assertThat(SubLevelRecordType.valueOf("HPROF_GC_ROOT_UNKNOWN")).isEqualTo(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN);
            assertThat(SubLevelRecordType.valueOf("UNKNOWN")).isEqualTo(SubLevelRecordType.UNKNOWN);
        }

        @Test
        void shouldThrowIllegalArgumentExceptionForInvalidEnumValue() {
            assertThatThrownBy(() -> SubLevelRecordType.valueOf("INVALID"))
                    .isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        void shouldHaveNoTagCollisionsAmongDeclaredConstants() {
            final SubLevelRecordType[] values = SubLevelRecordType.values();
            for (int i = 0; i < values.length; i++) {
                for (int j = i + 1; j < values.length; j++) {
                    assertThat(values[i].getTag())
                            .withFailMessage("Tag collision between %s and %s", values[i], values[j])
                            .isNotEqualTo(values[j].getTag());
                }
            }
        }

        @Test
        void shouldImplementRecordTypeInterface() {
            assertThat(SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN).isInstanceOf(RecordType.class);
        }
    }
}
