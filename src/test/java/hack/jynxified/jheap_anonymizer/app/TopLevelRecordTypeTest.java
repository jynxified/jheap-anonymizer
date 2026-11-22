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
class TopLevelRecordTypeTest {

    @Nested
    class GetTagGoodCaseTests {

        @ParameterizedTest(name = "{0} -> tag={1}")
        @CsvSource({
                "UNKNOWN,                 0",
                "HPROF_UTF8,               1",
                "HPROF_LOAD_CLASS,         2",
                "HPROF_UNLOAD_CLASS,       3",
                "HPROF_FRAME,              4",
                "HPROF_TRACE,              5",
                "HPROF_ALLOC_SITES,        6",
                "HPROF_HEAP_SUMMARY,       7",
                "HPROF_START_THREAD,      10",
                "HPROF_END_THREAD,        11",
                "HPROF_HEAP_DUMP,         12",
                "HPROF_CPU_SAMPLES,       13",
                "HPROF_CONTROL_SETTINGS,  14",
                "HPROF_HEAP_DUMP_SEGMENT, 28",
                "HPROF_HEAP_DUMP_END,     44"
        })
        void shouldReturnCorrectTagForEnumConstant(final TopLevelRecordType recordType, final byte expectedTag) {
            assertThat(recordType.getTag()).isEqualTo(expectedTag);
        }
    }

    @Nested
    class IsSubRecordTests {

        @ParameterizedTest(name = "{0} -> isSubRecord=false")
        @CsvSource({
                "UNKNOWN", "HPROF_UTF8", "HPROF_LOAD_CLASS", "HPROF_HEAP_DUMP", "HPROF_HEAP_DUMP_SEGMENT", "HPROF_HEAP_DUMP_END"
        })
        void shouldAlwaysReturnFalseForEveryConstant(final TopLevelRecordType recordType) {
            assertThat(recordType.isSubRecord()).isFalse();
        }

        @Test
        void shouldReturnFalseForEveryDeclaredConstantWithoutException() {
            for (final TopLevelRecordType recordType : TopLevelRecordType.values()) {
                assertThat(recordType.isSubRecord()).isFalse();
            }
        }
    }

    @Nested
    class GetEnumOfGoodCaseTests {

        @ParameterizedTest(name = "tag={0} -> {1}")
        @CsvSource({
                "0,  UNKNOWN",
                "1,  HPROF_UTF8",
                "12, HPROF_HEAP_DUMP",
                "28, HPROF_HEAP_DUMP_SEGMENT",
                "44, HPROF_HEAP_DUMP_END"
        })
        void shouldReturnMatchingEnumConstantForKnownTag(final byte tag, final TopLevelRecordType expected) {
            assertThat(TopLevelRecordType.getEnumOf(tag)).isEqualTo(expected);
        }

        @Test
        void shouldResolveEveryDeclaredConstantByItsOwnTag() {
            for (final TopLevelRecordType recordType : TopLevelRecordType.values()) {
                assertThat(TopLevelRecordType.getEnumOf(recordType.getTag())).isEqualTo(recordType);
            }
        }
    }

    @Nested
    class GetEnumOfBadCaseTests {

        @ParameterizedTest(name = "tag={0} -> UNKNOWN")
        @CsvSource({
                "8",    // 0x08, not used by any top-level constant
                "127",  // 0x7F
                "-1",   // 0xFF, used only by SubLevelRecordType.HPROF_GC_ROOT_UNKNOWN
                "-128"  // 0x80
        })
        void shouldReturnUnknownForUnrecognizedTag(final byte tag) {
            assertThat(TopLevelRecordType.getEnumOf(tag)).isEqualTo(TopLevelRecordType.UNKNOWN);
        }
    }

    @Nested
    class EnumContractTests {

        @Test
        void shouldContainAllExpectedEnumValuesInCorrectOrder() {
            assertThat(TopLevelRecordType.values()).containsExactly(
                    TopLevelRecordType.HPROF_UTF8,
                    TopLevelRecordType.HPROF_LOAD_CLASS,
                    TopLevelRecordType.HPROF_UNLOAD_CLASS,
                    TopLevelRecordType.HPROF_FRAME,
                    TopLevelRecordType.HPROF_TRACE,
                    TopLevelRecordType.HPROF_ALLOC_SITES,
                    TopLevelRecordType.HPROF_HEAP_SUMMARY,
                    TopLevelRecordType.HPROF_START_THREAD,
                    TopLevelRecordType.HPROF_END_THREAD,
                    TopLevelRecordType.HPROF_HEAP_DUMP,
                    TopLevelRecordType.HPROF_CPU_SAMPLES,
                    TopLevelRecordType.HPROF_CONTROL_SETTINGS,
                    TopLevelRecordType.HPROF_HEAP_DUMP_SEGMENT,
                    TopLevelRecordType.HPROF_HEAP_DUMP_END,
                    TopLevelRecordType.UNKNOWN
            );
        }

        @Test
        void shouldValueOfReturnCorrectEnumConstant() {
            assertThat(TopLevelRecordType.valueOf("HPROF_UTF8")).isEqualTo(TopLevelRecordType.HPROF_UTF8);
            assertThat(TopLevelRecordType.valueOf("UNKNOWN")).isEqualTo(TopLevelRecordType.UNKNOWN);
        }

        @Test
        void shouldThrowIllegalArgumentExceptionForInvalidEnumValue() {
            assertThatThrownBy(() -> TopLevelRecordType.valueOf("INVALID"))
                    .isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        void shouldHaveNoTagCollisionsAmongDeclaredConstants() {
            final TopLevelRecordType[] values = TopLevelRecordType.values();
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
            assertThat(TopLevelRecordType.HPROF_UTF8).isInstanceOf(RecordType.class);
        }
    }
}
