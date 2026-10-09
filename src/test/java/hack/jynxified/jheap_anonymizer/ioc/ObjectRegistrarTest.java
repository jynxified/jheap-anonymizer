package hack.jynxified.jheap_anonymizer.ioc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class ObjectRegistrarTest {

    @BeforeEach
    void clearRegistry() throws Exception {
        final Field registryField = ObjectRegistrar.class.getDeclaredField("registry");
        registryField.setAccessible(true);
        final Map<?, ?> registry = (Map<?, ?>) registryField.get(null);
        registry.clear();
    }

    @Nested
    class ConstructorTests {

        @Test
        void shouldBePrivateConstructor() throws Exception {
        	final Constructor<ObjectRegistrar> constructor = ObjectRegistrar.class.getDeclaredConstructor();
            
            assertThat(Modifier.isPrivate(constructor.getModifiers())).isTrue();
            
            constructor.setAccessible(true);
            final ObjectRegistrar instance = constructor.newInstance();
            assertThat(instance).isNotNull();
        }
    }

    @Nested
    class RegisterTests {

        @Test
        void shouldThrowNullPointerExceptionWhenObjectsArrayIsNull() {
            assertThatThrownBy(() -> ObjectRegistrar.register((Object[]) null))
                    .isInstanceOf(NullPointerException.class)
                    .hasMessage("objects is null");
        }

        @Test
        void shouldRegisterSingleObjectAndRetrieveIt() {
        	final String testString = "Hello World";

            ObjectRegistrar.register(testString);

            assertThat(ObjectRegistrar.get(String.class)).isEqualTo(testString);
        }

        @Test
        void shouldRegisterMultipleObjectsInSingleCall() {
        	final Integer testInt = 42;
        	final Double testDouble = 3.14;

            ObjectRegistrar.register(testInt, testDouble);

            assertThat(ObjectRegistrar.get(Integer.class)).isEqualTo(testInt);
            assertThat(ObjectRegistrar.get(Double.class)).isEqualTo(testDouble);
        }

        @Test
        void shouldOverwritePreviousRegistrationForSameClass() {
        	final String initialString = "First";
        	final String updatedString = "Second";

            ObjectRegistrar.register(initialString);
            ObjectRegistrar.register(updatedString);

            assertThat(ObjectRegistrar.get(String.class)).isEqualTo(updatedString);
        }
    }

    @Nested
    class GetTests {

        @Test
        void shouldThrowIllegalStateExceptionWhenClassIsNotRegistered() {
            assertThatThrownBy(() -> ObjectRegistrar.get(Long.class))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("No registration for class java.lang.Long");
        }

        @Test
        void shouldReturnCorrectlyTypedInstanceWhenRegistered() {
        	final StringBuilder builder = new StringBuilder("test");

            ObjectRegistrar.register(builder);

            final StringBuilder retrieved = ObjectRegistrar.get(StringBuilder.class);
            assertThat(retrieved)
                    .isNotNull()
                    .isSameAs(builder);
        }
    }
}