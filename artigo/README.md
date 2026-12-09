# Artigo do TCC (IEEEtran, português)

- `main.tex` é o documento principal; as seções ficam em `sections/`.
- `\pend{...}` marca trechos que dependem de implementação ou decisão e `\res{...}` marca números que virão da campanha final. Os dois aparecem em vermelho no PDF.
- `refs.bib`: entradas com o campo `verificar` ainda precisam de conferência (páginas, DOI etc.).
- Compilar: `latexmk -pdf main.tex`. No Overleaf, defina `artigo/main.tex` como documento principal (Menu → Main document).
