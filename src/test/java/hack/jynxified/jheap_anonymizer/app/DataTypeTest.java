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
class DataTypeTest {

    @Nested
    class GetTypeIdTests {

        @ParameterizedTest(name = "{0} -> typeId={1}")
        @CsvSource({
                "UNKNOWN, 0",
                "ARRAY,   1",
                "OBJECT,  2",
                "BOOLEAN, 4",
                "CHAR,    5",
                "FLOAT,   6",
                "DOUBLE,  7",
                "BYTE,    8",
                "SHORT,   9",
                "INTEGER, 10",
                "LONG,    11"
        })
        void shouldReturnCorrectTypeIdForEnumConstant(final DataType dataType, final int expectedTypeId) {
            assertThat(dataType.getTypeId()).isEqualTo(expectedTypeId);
        }
    }

    @Nested
    class GetTypeForGoodCaseTests {

        @ParameterizedTest(name = "typeId={0} -> {1}")
        @CsvSource({
                "0,  UNKNOWN",
                "1,  ARRAY",
                "2,  OBJECT",
                "4,  BOOLEAN",
                "5,  CHAR",
                "6,  FLOAT",
                "7,  DOUBLE",
                "8,  BYTE",
                "9,  SHORT",
                "10, INTEGER",
                "11, LONG"
        })
        void shouldReturnMatchingDataTypeForKnownTypeId(final int typeId, final DataType expected) {
            assertThat(DataType.getTypeFor(typeId)).isEqualTo(expected);
        }
    }

    @Nested
    class GetTypeForBadCaseTests {

        @ParameterizedTest(name = "typeId={0} -> UNKNOWN")
        @CsvSource({
                "-1",
                "3",
                "12",
                "999",
                "-2147483648",
                "2147483647"
        })
        void shouldReturnUnknownForUnrecognizedTypeId(final int typeId) {
            assertThat(DataType.getTypeFor(typeId)).isEqualTo(DataType.UNKNOWN);
        }
    }

    @Nested
    class IsReferenceGoodCaseTests {

        @ParameterizedTest(name = "typeId={0} -> true")
        @CsvSource({
                "1", // ARRAY
                "2"  // OBJECT
        })
        void shouldReturnTrueForReferenceTypeIds(final int typeId) {
            assertThat(DataType.isReference(typeId)).isTrue();
        }
    }

    @Nested
    class IsReferenceBadCaseTests {

        @ParameterizedTest(name = "typeId={0} -> false")
        @CsvSource({
                "0",  // UNKNOWN
                "4",  // BOOLEAN
                "5",  // CHAR
                "6",  // FLOAT
                "7",  // DOUBLE
                "8",  // BYTE
                "9",  // SHORT
                "10", // INTEGER
                "11", // LONG
                "3",  // unused/unrecognized typeId
                "-1", // unrecognized typeId
                "999" // unrecognized typeId
        })
        void shouldReturnFalseForNonReferenceOrUnrecognizedTypeIds(final int typeId) {
            assertThat(DataType.isReference(typeId)).isFalse();
        }
    }

    @Nested
    class EnumContractTests {

        @Test
        void shouldContainAllExpectedEnumValuesInCorrectOrder() {
            assertThat(DataType.values()).containsExactly(
                    DataType.UNKNOWN,
                    DataType.ARRAY,
                    DataType.OBJECT,
                    DataType.BOOLEAN,
                    DataType.CHAR,
                    DataType.FLOAT,
                    DataType.DOUBLE,
                    DataType.BYTE,
                    DataType.SHORT,
                    DataType.INTEGER,
                    DataType.LONG
            );
        }

        @Test
        void shouldValueOfReturnCorrectEnumConstant() {
            assertThat(DataType.valueOf("UNKNOWN")).isEqualTo(DataType.UNKNOWN);
            assertThat(DataType.valueOf("OBJECT")).isEqualTo(DataType.OBJECT);
            assertThat(DataType.valueOf("LONG")).isEqualTo(DataType.LONG);
        }

        @Test
        void shouldThrowIllegalArgumentExceptionForInvalidEnumValue() {
            assertThatThrownBy(() -> DataType.valueOf("INVALID"))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }
}
