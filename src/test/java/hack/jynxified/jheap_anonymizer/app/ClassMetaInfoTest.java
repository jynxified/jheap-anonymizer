package hack.jynxified.jheap_anonymizer.app;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class ClassMetaInfoTest {

    @Nested
    class ConstructorAndGetterTests {

        @Test
        void shouldStoreAndReturnClassId() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1001L, 2002L, new byte[] {1, 2, 3});

            assertThat(classMetaInfo.getClassId()).isEqualTo(1001L);
        }

        @Test
        void shouldStoreAndReturnSuperClassId() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1001L, 2002L, new byte[] {1, 2, 3});

            assertThat(classMetaInfo.getSuperClassId()).isEqualTo(2002L);
        }

        @Test
        void shouldStoreAndReturnInstanceFieldTypes() {
            final byte[] fieldTypes = {4, 5, 8};
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, 2L, fieldTypes);

            assertThat(classMetaInfo.getInstanceFieldTypes()).containsExactly(fieldTypes);
        }

        @Test
        void shouldAllowZeroSuperClassIdWhenClassHasNoSuperclass() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1001L, 0L, new byte[0]);

            assertThat(classMetaInfo.getSuperClassId()).isZero();
        }

        @Test
        void shouldAllowEmptyInstanceFieldTypesArrayWhenClassHasNoFields() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, 0L, new byte[0]);

            assertThat(classMetaInfo.getInstanceFieldTypes()).isEmpty();
        }
    }

    @Nested
    class ConstructorBadCaseTests {

        @Test
        void shouldAllowNegativeClassIdWithoutValidation() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(-1L, 0L, new byte[0]);

            assertThat(classMetaInfo.getClassId()).isEqualTo(-1L);
        }

        @Test
        void shouldAllowNegativeSuperClassIdWithoutValidation() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, -5L, new byte[0]);

            assertThat(classMetaInfo.getSuperClassId()).isEqualTo(-5L);
        }

        @Test
        void shouldAllowNullInstanceFieldTypesWithoutValidation() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, 2L, null);

            assertThat(classMetaInfo.getInstanceFieldTypes()).isNull();
        }
    }

    @Nested
    class InstanceFieldTypesAliasingTests {

        @Test
        void shouldReturnSameArrayReferenceWithoutDefensiveCopy() {
            final byte[] fieldTypes = {1, 2, 3};
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, 2L, fieldTypes);

            assertThat(classMetaInfo.getInstanceFieldTypes()).isSameAs(fieldTypes);
        }

        @Test
        void shouldReflectExternalMutationOfOriginalArrayDueToMissingDefensiveCopy() {
            final byte[] fieldTypes = {1, 2, 3};
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, 2L, fieldTypes);

            fieldTypes[0] = 99;

            assertThat(classMetaInfo.getInstanceFieldTypes()[0]).isEqualTo((byte) 99);
        }
    }

    @Nested
    class ToStringTests {

        @Test
        void shouldContainAllFieldsInReadableFormat() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1001L, 2002L, new byte[] {1, 2, 3});

            assertThat(classMetaInfo.toString())
                    .isEqualTo("ClassMetaInfo [classId=1001, superClassId=2002, instanceFieldTypes=[1, 2, 3]]");
        }

        @Test
        void shouldRenderEmptyInstanceFieldTypesArrayAsEmptyBrackets() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, 0L, new byte[0]);

            assertThat(classMetaInfo.toString())
                    .isEqualTo("ClassMetaInfo [classId=1, superClassId=0, instanceFieldTypes=[]]");
        }

        @Test
        void shouldRenderNullInstanceFieldTypesAsNullWithoutThrowing() {
            final ClassMetaInfo classMetaInfo = new ClassMetaInfo(1L, 0L, null);

            assertThat(classMetaInfo.toString())
                    .isEqualTo("ClassMetaInfo [classId=1, superClassId=0, instanceFieldTypes=null]");
        }
    }
}
