# Cisco IOS ACL Mester – Interaktív Gyakorló & Packet Tracer Labor

Teljesen statikus (HTML/CSS/JS) webalkalmazás + valódi letölthető Cisco Packet Tracer (`.pkt`) laborfájl a **Standard** és **Extended** (számozott és nevezett) ACL-ek gyakorlásához.

## Tartalom
1. **Elmélet & Logika** – Router-szemszögű `IN`/`OUT` működés, top-down kiértékelés, implicit `deny`, Standard vs Extended összehasonlítás, számozott és nevezett szintaxisok, kereshető Port & Protokoll kisokos.
2. **Wildcard Labor** – Bitenkénti (32-bites) megjelenítő, alhálózati maszk ↔ wildcard átváltó, élő IP-illeszkedés tesztelő és villámgyakorló.
3. **Interaktív Szimulátor** – Valódi Cisco IOS CLI értelmező (R1 és R2), interaktív topológia aktív ACL-jelvényekkel, 12 logikusan felépített feladat + Szabad Homokozó mód + Egyedi Csomagtesztelő.
4. **Tesztgenerátor** – Dinamikus és elméleti kérdések, köztük élő „Átmegy vagy Eldobódik?” ACL-kiértékeléssel.
5. **Packet Tracer Labor (`downloads/ACL_Gyakorlo_Kezdo.pkt`)** – Előre felépített, azonnal működő Packet Tracer topológia (2911 routerek, 2960 switchek, PC-k, HTTP/HTTPS/DNS/FTP szerverek, VTY elérés), interaktív feladatlistával és rejtett tanári megoldókulccsal.

## Ingyenes közzététel más hálózatról elérhetővé tételhez
Mivel az oldal nem igényel backend szervert, bármelyik alábbi ingyenes szolgáltatással 1 perc alatt nyilvános HTTPS linket kaphatsz a diákoknak:
- **GitHub Pages:** Töltsd fel a mappa tartalmát egy nyilvános GitHub repóba (pl. `ptnetworkmechwart/acl-gyakorlo`), majd *Settings → Pages → Deploy from branch (main)*.
- **Netlify Drop:** Húzd be a teljes `acl-gyakorlo` mappát az `https://app.netlify.com/drop` oldalra.
- **Cloudflare Pages:** Kösd össze a GitHub repóval vagy töltsd fel közvetlenül a mappát.
