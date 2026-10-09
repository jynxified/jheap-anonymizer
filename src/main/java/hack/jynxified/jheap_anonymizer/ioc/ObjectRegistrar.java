package hack.jynxified.jheap_anonymizer.ioc;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

public final class ObjectRegistrar {

	private static final Map<Class<? extends Object>, Object> registry = new HashMap<>();
	
	private ObjectRegistrar() {}
	
	public static void register(final Object ... objects) {
		Objects.requireNonNull(objects, "objects is null");
		Arrays.asList(objects).forEach(obj -> registry.put(obj.getClass(), obj));
	}

	@SuppressWarnings("unchecked")
	public static <T extends Object> T get(final Class<T> clazz) {
		if(!registry.containsKey(clazz)) {
			throw new IllegalStateException(String.format("No registration for class %s", clazz.getName()));
		}
		return (T) registry.get(clazz);
	}
}
