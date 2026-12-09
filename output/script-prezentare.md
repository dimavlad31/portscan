# PortScope — script de prezentare (~10 minute)

Textul are ~760 de cuvinte: citit continuu durează ~6 minute; cu pauze, arătat pe slide și schimbat slide-urile ajungi la ~9 minute, deci ai un minut de rezervă.
Timpul din paranteză este cât să stai pe slide (cu pauze); cel din dreapta, unde ar trebui să fii la final.
**Îngroșat** = ideea pe care trebuie s-o rețină publicul dacă reții doar o frază.

---

## 1 · PortScope (20 s) — 0:20

Bună ziua. Suntem Dima Dan, Dima Vlad și Crihana Dragoș și vă prezentăm PortScope: o aplicație care scanează porturile cu ajutorul unor agenți AI care rulează local. Pe scurt: **AI-ul coordonează, iar măsurătorile le fac unelte clasice, verificabile.**

## 2 · Problema și obiectivul (45 s) — 1:05

Scanerele clasice, ca nmap, sunt foarte bune la colectat date, dar îți dau mii de stări brute. Interpretarea și raportul le faci tu, manual.

Pe de altă parte, dacă lași un model de limbaj liber în rețea, poate inventa rezultate sau poate rula comenzi riscante.

Obiectivul nostru a fost să le combinăm: **agenții AI decid ce unealtă folosesc, dar uneltele de rețea rămân deterministe**, iar la final primim un raport cu dovezi, incertitudini și jurnal complet.

## 3 · Scanarea porturilor pe scurt (45 s) — 1:50

Trimitem un SYN către port.

Dacă primim SYN/ACK, un serviciu ascultă: portul e **deschis**. Dacă primim RST, hostul răspunde, dar nimic nu ascultă: portul e **închis**.

Dacă nu primim nimic, avem un timeout. Poate fi un firewall, poate fi un pachet pierdut. De aceea nu spunem „filtrat”, ci **„neconcludent”: nu afirmăm ce nu putem dovedi.**

## 4 · Două motoare de scanare (55 s) — 2:45

Aplicația are două motoare.

**TCP connect** este cel implicit: face handshake-ul complet, nu cere privilegii și e scris direct în Node. Pe porturile neconcludente face reîncercări cu timeout mai mare. Dezavantajul: conexiunea completă apare în logurile serviciului.

**Half-open SYN** folosește nmap. Trimite SYN, primește SYN/ACK și răspunde cu RST, fără să termine conexiunea, deci e mai rapid. Are nevoie de drepturi de Administrator.

Nu folosim tehnici de evaziune: scopul e să comparăm metodele, nu să ne ascundem.

## 5 · Arhitectura (65 s) — 3:50

Utilizatorul lucrează în interfața web, care vorbește cu un server local. Orchestratorul împarte porturile în loturi și pornește agenții AI.

Agenții rulează pe un model local, prin Ollama, deci datele nu pleacă de pe calculator.

**Un agent nu scanează direct: cere o unealtă**, printr-un tool call. Cererea trece prin validator, care acceptă doar lotul alocat agentului și o singură execuție. Abia apoi motorul de scanare face treaba.

După scanare, rezultatele trec prin corelare CVE, verificare față de istoric, interpretare AI și ajung într-un raport PDF și JSON. Pe slide, casetele violet sunt partea de AI; restul e cod determinist.

## 6 · Bucla agentului (50 s) — 4:40

Bucla unui agent are cinci pași.

Unu: planificatorul primește ținta și un buget fix de porturi. Doi: agentul cere unealta pentru lotul lui. Trei: backendul validează cererea. Dacă modelul încearcă să adauge porturi, să schimbe argumentele sau să repete scanarea, cererea e refuzată. Patru: scanarea se face determinist. Cinci: modelul primește înapoi doar totaluri și cel mult 32 de exemple, pe care le rezumă.

Ideea-cheie: **AI-ul decide, backendul execută, iar textul modelului nu devine niciodată probă.**

## 7 · Paralelism (45 s) — 5:25

Ca să fie rapid, lucrăm în paralel. La o scanare completă, de 65.535 de porturi, cu patru agenți, fiecare primește circa 16.000 de porturi, fără suprapuneri.

Avem un plafon global de conexiuni simultane, de exemplu 32, care se împarte egal: **32 împărțit la 4 înseamnă 8 conexiuni pe agent**, deci nu depășim niciodată plafonul.

Se pot alege 1, 2, 4 sau 8 agenți. Pentru scanări mici, de până la 32 de porturi, agenții se împart pe categorii: web, infrastructură și date.

## 8 · După scanare (60 s) — 6:25

Pentru fiecare port deschis presupunem serviciul după numărul portului și căutăm într-o bază CVE offline vulnerabilități cunoscute.

Le ordonăm după KEV, catalogul vulnerabilităților exploatate activ, apoi după severitate, CVSS, și după probabilitatea de exploatare, EPSS. **Este doar o căutare: nu rulăm exploit-uri.**

Dacă importăm inventarul cu versiunile reale, lista devine precisă: Apache 2.4.49 rămâne vulnerabil, Apache 2.4.62 nu mai are niciun candidat.

În paralel, verificarea automată controlează coerența probelor și compară cu ultimele 10 scanări ale aceleiași adrese.

## 9 · Laborator de test (70 s) — 7:35

Ca să testăm pe ceva real, am construit un laborator în Docker cu cinci servicii, cu versiuni fixate.

Pe portul 80, un Apache 2.4.49 vulnerabil. Pe 8080, același Apache, în versiunea corectată, ca martor. Apoi OpenSSH 9.3p2, din intervalul vulnerabilității regreSSHion, un Redis fără parolă și un server FTP actual.

În dreapta este rularea reală, cronometrată din jurnal. Planificatorul pornește, trei agenți lucrează în paralel, fiecare cere singur unealta, iar probele revin în câteva milisecunde.

**Aproape tot timpul, cele 45 de secunde, l-au consumat modelele AI, nu scanarea.**

## 10 · Rezultat (70 s) — 8:45

16 porturi scanate, 7 deschise: cele cinci din laborator, plus SMB-ul calculatorului gazdă și aplicația însăși.

Doar după numărul portului, aplicația a propus 9 candidați CVE. **După ce am importat inventarul cu versiunile reale, au rămas 5.**

Apache-ul vulnerabil a fost prins cu ambele CVE-uri din KEV, iar versiunile corectate, Apache 2.4.62 și vsftpd, ies curate. OpenSSH și Redis rămân „de confirmat”, pentru că versiunea singură nu dovedește vulnerabilitatea.

În dreapta e captura din aplicație, iar totul se exportă în PDF și JSON, cu toate probele.

## 11 · Mulțumim (10 s) — 8:55

Vă mulțumim pentru atenție! Așteptăm întrebările dumneavoastră.

---

**Dacă rămâi în urmă cu timpul:** pe slide-ul 7 spune doar fraza îngroșată, iar pe slide-ul 4 sari peste reîncercări și loguri. Câștigi aproximativ 40 de secunde.
