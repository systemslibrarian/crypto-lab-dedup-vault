import { defineConfig } from "vite";
import pyodideAssets from "crypto-lab-hidden-bit/vite-pyodide";
import pythonKit from "crypto-lab-hidden-bit/vite-python-kit";

export default defineConfig({
  base: "/crypto-lab-dedup-vault/",
  build: {
    sourcemap: true,
    target: "es2022",
    rollupOptions: { input: { index: "index.html" } },
  },
  plugins: [
    pyodideAssets(),
    pythonKit({
      fileName: "dedup-vault-python-kit.zip",
      prefix: "dedup-vault-python-kit",
    }),
  ],
});
