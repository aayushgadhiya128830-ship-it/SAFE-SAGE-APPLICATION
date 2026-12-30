import java.io.File;
import java.lang.reflect.*;
import java.util.*;

/** Minimal JUnit-4-style runner: discovers every *Test class under the given directory and runs @Test methods. */
public class RunTests {
  static void scan(File dir, String pkg, List<String> out) {
    File[] fs = dir.listFiles(); if (fs == null) return;
    for (File f : fs) {
      if (f.isDirectory()) scan(f, pkg.isEmpty() ? f.getName() : pkg + "." + f.getName(), out);
      else if (f.getName().endsWith("Test.class")) out.add(pkg + "." + f.getName().replace(".class", ""));
    }
  }
  public static void main(String[] a) throws Exception {
    List<String> classes = new ArrayList<>(); scan(new File(a[0], "com"), "com", classes); Collections.sort(classes);
    int pass = 0, fail = 0;
    for (String cn : classes) {
      Class<?> c = Class.forName(cn);
      for (Method m : c.getDeclaredMethods()) {
        if (m.getAnnotation(org.junit.Test.class) == null) continue;
        Object o = c.getDeclaredConstructor().newInstance();
        try { m.invoke(o); pass++; }
        catch (InvocationTargetException e) { fail++; System.out.println("FAIL " + c.getSimpleName() + "." + m.getName() + " -> " + e.getCause()); }
        finally { for (Method x : c.getDeclaredMethods()) if (x.getAnnotation(org.junit.After.class) != null) x.invoke(o); }
      }
    }
    System.out.println(pass + " passed, " + fail + " failed (" + classes.size() + " test classes)"); System.exit(fail == 0 ? 0 : 1);
  }
}
