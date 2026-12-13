"""Assemble the final report from the other documents."""
import pathlib, re
d = pathlib.Path(__file__).parent
ch = dict(re.findall(r"^## (.+?)\n(.*?)(?=^## |\Z)", (d/"07_chapitres.md").read_text(encoding="utf-8"), re.S | re.M))
def inc(f):   # drop the file title, demote headings one level
    t = (d/f).read_text(encoding="utf-8").split("\n", 1)[1]
    return re.sub(r"^(#+) ", r"#\1 ", t, flags=re.M)
out = ["# Conception d'une plateforme de supervision et de détection des menaces dans le Cloud",
       "Réalisé par : [noms] · Encadrant : Pr. JAADOUNI Hatim · EMSI 2026-2027", "## Remerciements\n[À rédiger]",
       "## Introduction générale\n" + ch["Introduction générale"],
       "## 1. Cahier des charges" + inc("01_cahier_des_charges.md"), "## 2. État de l'art" + inc("02_etat_de_l_art.md"),
       "## 3. Conception" + inc("03_architecture.md"), "## 4. Réalisation\n" + ch["Réalisation"],
       "## 5. Tests et résultats\n" + ch["Tests et résultats"] + inc("06_rapport_de_tests.md"),
       "## 6. Limites et perspectives\n" + ch["Limites et perspectives"], "## Conclusion\n" + ch["Conclusion"],
       "## Annexe A. Couverture ATT&CK" + inc("05_matrice_attack.md"), "## Annexe B. Bibliothèque de règles" + inc("04_bibliotheque_regles.md")]
(d/"RAPPORT_FINAL.md").write_text("\n\n".join(out), encoding="utf-8", newline="\n")
