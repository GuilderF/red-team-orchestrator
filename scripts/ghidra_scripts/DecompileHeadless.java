// DecompileHeadless.java — decompila funções do programa e salva em um .c.
//
// Os argumentos vêm de variáveis de ambiente (o analyzeHeadless do Ghidra 12
// não aceita mais -scriptArgs):
//   GHIDRA_OUT   caminho do arquivo .c de saída (default: <program>.c)
//   GHIDRA_FUNC  (opcional) nome da função a decompilar; se vazio, decompila
//                todas as funções definidas no binário (pula imports/thunks)
//   GHIDRA_MAX   (opcional) máx. de funções (0 = sem limite)
//
// Cópia de referência versionada. O lab usa uma cópia em
// ~/ultron-lab/tools/ghidra_scripts/DecompileHeadless.java (a tool procura lá
// primeiro e, na falta, nesta cópia do repositório).
//
// @category Decompiler
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DecompileHeadless extends GhidraScript {

	private static String env(String k) {
		String v = System.getenv(k);
		return (v == null) ? "" : v.trim();
	}

	@Override
	public void run() throws Exception {
		String outPath = env("GHIDRA_OUT");
		if (outPath.isEmpty()) {
			outPath = currentProgram.getName() + ".c";
		}
		String want = env("GHIDRA_FUNC");
		int maxFuncs = 0;
		try {
			maxFuncs = Integer.parseInt(env("GHIDRA_MAX"));
		} catch (NumberFormatException e) {
			maxFuncs = 0;
		}

		PrintWriter pw = new PrintWriter(new FileWriter(outPath));
		DecompInterface ifc = new DecompInterface();
		ifc.openProgram(currentProgram);
		int count = 0;

		if (!want.isEmpty()) {
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				if (f.getName().equals(want)) {
					count += dump(pw, ifc, f, 60);
					break;
				}
			}
			if (count == 0) {
				pw.println("// FUNCAO NAO ENCONTRADA: " + want);
			}
		} else {
			FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
			while (it.hasNext() && !monitor.isCancelled()) {
				Function f = it.next();
				if (f.isExternal() || f.isThunk()) {
					continue;
				}
				if (maxFuncs > 0 && count >= maxFuncs) {
					break;
				}
				count += dump(pw, ifc, f, 30);
			}
		}

		pw.close();
		ifc.dispose();
		println("DECOMPILED " + count + " functions -> " + outPath);
	}

	private int dump(PrintWriter pw, DecompInterface ifc, Function f, int timeoutSecs) {
		DecompileResults r = ifc.decompileFunction(f, timeoutSecs, monitor);
		if (r != null && r.decompileCompleted()) {
			pw.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
			pw.println(r.getDecompiledFunction().getC());
			pw.println();
			return 1;
		}
		return 0;
	}
}
