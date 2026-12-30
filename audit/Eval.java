import com.safesage.user.risk.*;
import java.nio.file.*; import java.util.*;
public class Eval {
  public static void main(String[] a) throws Exception {
    int thr = a.length > 0 ? Integer.parseInt(a[0]) : 30;
    Map<String,int[]> byKind = new TreeMap<>(); int[] tot = new int[4]; List<String> misses = new ArrayList<>(); int dangerousNo = 0, inconclusiveMal = 0;
    for (String line : Files.readAllLines(Paths.get(System.getProperty("corpus","corpus.tsv")))) {
      if (line.startsWith("#") || line.trim().isEmpty()) continue;
      String[] p = line.split("\t", 3); String kind = p[0]; boolean mal = p[1].equals("MAL"); String s = p[2];
      RiskResult r;
      switch (kind) { case "url": r = RiskEngine.analyzeUrl(s); break; case "upi": case "phone": r = RiskEngine.analyzeIdentifier(s); break; default: r = RiskEngine.analyzeText(s); }
      boolean pos = r.score >= thr;
      int[] k = byKind.computeIfAbsent(kind, x -> new int[4]); int idx = mal ? (pos ? 0 : 3) : (pos ? 1 : 2);
      k[idx]++; tot[idx]++;
      if (mal && !pos && r.verdict == RiskResult.Verdict.NO_INDICATORS) dangerousNo++;
      if (mal && !pos && r.verdict == RiskResult.Verdict.INCONCLUSIVE) inconclusiveMal++;
      if (idx == 1 || idx == 3) misses.add((idx == 1 ? "FALSE-POS " : "FALSE-NEG ") + "[" + kind + " score=" + r.score + "] " + (s.length() > 95 ? s.substring(0, 95) + "..." : s));
    }
    for (Map.Entry<String,int[]> e : byKind.entrySet()) print(e.getKey(), e.getValue());
    print("ALL", tot);
    System.out.println("malicious samples labelled NO INDICATORS FOUND (the dangerous miss): " + dangerousNo + " | labelled INCONCLUSIVE: " + inconclusiveMal);
    for (String m : misses) System.out.println("  " + m);
  }
  static void print(String n, int[] c) {
    double p = c[0] + c[1] == 0 ? 0 : c[0] / (double) (c[0] + c[1]); double r = c[0] + c[3] == 0 ? 0 : c[0] / (double) (c[0] + c[3]); double f = p + r == 0 ? 0 : 2 * p * r / (p + r);
    System.out.printf("%-6s TP=%-3d FP=%-3d TN=%-3d FN=%-3d precision=%.2f recall=%.2f F1=%.2f%n", n, c[0], c[1], c[2], c[3], p, r, f);
  }
}
