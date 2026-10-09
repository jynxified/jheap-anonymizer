package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class AnonymizationLevelTest {

    @Nested
    class IsAtLeastTests {

        @ParameterizedTest(name = "current={0}, target={1} -> expectedResult={2}")
        @CsvSource({
                "STANDARD, STANDARD, true",
                "STANDARD, EXTENDED, false",
                "STANDARD, MAXIMUM,  false",
                
                "EXTENDED, STANDARD, true",
                "EXTENDED, EXTENDED, true",
                "EXTENDED, MAXIMUM,  false",
                
                "MAXIMUM,  STANDARD, true",
                "MAXIMUM,  EXTENDED, true",
                "MAXIMUM,  MAXIMUM,  true"
        })
        void shouldReturnCorrectComparisonForIsAtLeast(
                AnonymizationLevel currentLevel, 
                AnonymizationLevel targetLevel, 
                boolean expectedResult) {

            final boolean result = currentLevel.isAtLeast(targetLevel);

            assertThat(result).isEqualTo(expectedResult);
        }

        @Test
        void shouldThrowNullPointerExceptionWhenTargetLevelIsNull() {
            assertThatThrownBy(() -> AnonymizationLevel.STANDARD.isAtLeast(null))
                    .isInstanceOf(NullPointerException.class);
        }
    }

    @Nested
    class EnumContractTests {

        @Test
        void shouldContainAllExpectedEnumValuesInCorrectOrder() {
            assertThat(AnonymizationLevel.values()).containsExactly(
                    AnonymizationLevel.STANDARD,
                    AnonymizationLevel.EXTENDED,
                    AnonymizationLevel.MAXIMUM
            );
        }

        @Test
        void shouldValueOfReturnCorrectEnumConstant() {
            assertThat(AnonymizationLevel.valueOf("STANDARD")).isEqualTo(AnonymizationLevel.STANDARD);
            assertThat(AnonymizationLevel.valueOf("EXTENDED")).isEqualTo(AnonymizationLevel.EXTENDED);
            assertThat(AnonymizationLevel.valueOf("MAXIMUM")).isEqualTo(AnonymizationLevel.MAXIMUM);
        }

        @Test
        void shouldThrowIllegalArgumentExceptionForInvalidEnumValue() {
            assertThatThrownBy(() -> AnonymizationLevel.valueOf("INVALID"))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }
}