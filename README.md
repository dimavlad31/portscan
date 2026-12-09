# PortScope

Aplicație locală pentru proiectul „Port scanning using AI agents”: Dima Dan, Dima Vlad, Crihana Dragoș.

## Pornire

Necesită Node.js 22+ și Python 3 cu `reportlab` pentru PDF. Backendul și interfața nu au dependențe npm.

```powershell
python -m pip install reportlab
node server.mjs
```

Deschide http://127.0.0.1:8787. Runtime-ul Codex inclus pe această mașină are deja Node, Python și reportlab; generatorul PDF îl găsește automat. Pentru alt Python setează `$env:PDF_PYTHON = 'C:\cale\python.exe'`. Pentru a porni din terminalul obișnuit este necesară instalarea Node în PATH.

Implicit se acceptă numai `127.0.0.1` și `::1`. Pentru un mediu autorizat, configurează adrese **exacte**, private:

```powershell
$env:PORTSCOPE_TARGETS = '127.0.0.1,::1,192.168.1.20'
node server.mjs
```

Serverul ascultă exclusiv pe localhost. Refuză adrese publice, hostnames, porturi în afara intervalului 1–65535 și execuții de scanare simultane. Acceptă selecții și intervale precum `22,80,443` sau `1-65535`. O singură execuție poate conține mai mulți agenți în paralel. Nu există scanare stealth, ocolire firewall, raw sockets, comenzi generate de model sau exploatare. Oprirea unei execuții păstrează rezultatele parțiale și închide conexiunile active. La repornire, execuțiile active din istoric sunt marcate întrerupte.

## Scanare TCP completă în paralel

În pagină, profilul **Toate porturile TCP** selectează porturile **1–65535** (portul 0 este rezervat și nu se scanează). Alege 1, 2, 4 sau 8 agenți pentru loturi mari și plafonul global de 8, 16 sau 32 conexiuni simultane. Implicit: 4 agenți și maximum 32 conexiuni în total. Se folosește TCP connect activ, timeout 1 secundă, fără pauza artificială de 100 ms din prima versiune. Pentru UDP există un motor separat (`nmap -sU`), descris mai jos.

Loturile mari se împart echilibrat și fără suprapuneri. Fiecare agent are maximum `floor(plafon / număr_ramuri)` conexiuni, astfel încât suma rămâne sub plafon. Agenții sunt programați prin `Promise.all`; uneltele TCP lucrează în paralel, iar inferențele pe GPU sunt programate independent de Ollama. Mai mulți agenți nu garantează inferență paralelă sau un timp mai bun; viteza depinde în principal de conexiunile simultane, timeouturi și țintă. Interfața și raportul arată vârful măsurat de conexiuni.

Progresul folosește răspunsuri API compacte, iar tabelul are filtre și pagini de 100 rânduri. PDF-ul unei scanări mari include totalurile complete, până la 200 porturi deschise și 20 probe neconcludente. **JSON-ul conține toate rezultatele individuale**, inclusiv porturile închise. Datele sunt salvate periodic în timpul scanării și la final; o oprire forțată a procesului poate pierde ultima secundă de probe nesalvate.

## Reîncercări pe porturi neconcludente

Fiecare probă este un `TCP connect`. Un rezultat **neconcludent** (timeout sau eroare de rețea, nu `ECONNREFUSED`) poate fi reîncercat de 0, 1 sau 2 ori, configurabil în pagină (implicit 1). Reîncercarea folosește o a doua conexiune cu timeout extins (1000 ms + 1500 ms per încercare), ca să separe un port **filtrat** de o țintă temporar lentă sau indisponibilă. Numărul de porturi reîncercate apare în interfață, în raport și în JSON (`stats.retried`), iar dovada notează câte încercări s-au făcut.

Aceasta este robustețe de clasificare, **nu evaziune**. Node (`net`) execută doar conexiuni TCP complete; nu trimite pachete SYN/ACK brute și nu încearcă să evite detecția. Scopul este acuratețea stării, nu invizibilitatea — pe un mediu pe care ești autorizat să-l scanezi nu este nevoie să te ascunzi de el.

## Corelare CVE pentru porturile deschise

Pentru fiecare port **deschis**, aplicația caută într-o bază de cunoștințe CVE offline (`src/cve.mjs`) candidați cunoscuți pentru familia de serviciu presupusă: Apache httpd, OpenSSH, SMB, RDP, vsftpd, Redis, MySQL/MariaDB. Fiecare candidat are CVSS, severitate, marcaj KEV, scor EPSS, intervalul afectat și, unde există, **referința** către modulul Metasploit public asociat. Candidații sunt prioritizați KEV → CVSS → EPSS și apar în pagină, în PDF și în JSON (`cve`).

Dacă importați inventar cu versiuni (secțiunea „Ce susțin probele?”), corelarea filtrează candidații pe intervalul vulnerabil al versiunii declarate — de exemplu Apache `2.4.49` rămâne la CVE-2021-41773/42013, iar `2.4.62` nu produce niciun candidat.

Această etapă este **doar lookup**. Aplicația nu rulează niciun modul Metasploit și nu confirmă exploatabilitatea: referințele la module sunt resurse publice pentru verificare manuală separată, pe sisteme autorizate. Un candidat CVE este o ipoteză care necesită confirmarea serviciului și a versiunii, nu o vulnerabilitate dovedită. Validarea activă (de exemplu cu Metasploit) rămâne un pas manual, în afara buclei agenților, și nu este automatizată aici — automatizarea exploatării depășește scopul acestui instrument academic.

## Motoare de scanare: TCP connect, half-open SYN și UDP

În pagină poți alege metoda de scanare:

- **TCP connect** (implicit): integrat în Node, fără privilegii. Deschide o conexiune completă (`connect()`). Pe el se aplică reîncercările de mai sus.
- **Half-open SYN** (`nmap -sS`): trimite SYN și, la SYN/ACK, răspunde cu RST fără a finaliza handshake-ul. Node nu poate trimite pachete SYN brute (pe Windows trimiterea de TCP brut e blocată din XP SP2), așa că PortScope folosește **nmap** ca motor de pachete (prin Npcap) și parsează XML-ul în același pipeline: aceleași stări, aceeași corelare CVE, același raport.
- **Xmas** (`nmap -sX`): tot prin nmap; util pe ținte Unix/Linux. Pe Windows toate porturile apar închise (RFC 793 neurmat), fapt notat în jurnal.
- **UDP** (`nmap -sU`): scanează protocolul **UDP**, nu TCP. Tot prin nmap/Npcap, în același pipeline. UDP nu are handshake: un port deschis răspunde rar, iar lipsa răspunsului nu distinge un serviciu tăcut de un port filtrat, deci nmap raportează frecvent `open|filtered`, mapat la **neconcludent** (starea exactă rămâne în dovadă). Scanarea e lentă fiindcă nmap limitează ritmul UDP. Spre deosebire de TCP, numele serviciilor provin **din nmap**, nu din registrul local de porturi (care este TCP), tocmai ca să nu etichetăm greșit un port UDP și să producem candidați CVE falși; coloana afișează acum protocolul real (`PORT / UDP`). Corelarea CVE offline vizează familii TCP, deci porturile UDP deschise produc de regulă zero candidați.

Cerințe pentru SYN/Xmas/UDP: **nmap + Npcap** instalate și, de regulă, rulare ca **Administrator**. Dacă nmap lipsește, opțiunile sunt dezactivate în pagină. Fiecare agent (1/2/4/8) primește un lot disjunct și pornește un `nmap` propriu, în paralel; nmap gestionează ritmul și retransmisiile (`--max-retries`). Starea `filtered` (sau `open|filtered`) raportată de nmap apare ca neconcludent, cu starea exactă păstrată în dovadă.

Comanda folosită este `nmap <-sS|-sX|-sU> -n -Pn --max-retries N -p <porturi> <țintă>`, pe o țintă deja validată (privată/loopback, din allowlist). **Nu** se folosesc argumente de evaziune (fără `-D` decoys, `-f` fragmentare, `--spoof-mac`, `-T0`): scopul e compararea metodelor, nu eludarea detecției. Pentru teză, diferența `connect` vs `syn` vs `udp` se măsoară cel mai bine corelând cu logurile firewall/IDS.

## Perimetru întărit

`validateTarget` acceptă numai adrese IP **private sau loopback** care se află și în allowlist (`PORTSCOPE_TARGETS`). Adresele publice, cele link-local (inclusiv `169.254.169.254`, metadatele cloud) și cele IPv4-mapate în IPv6 (`::ffff:…`) sunt refuzate chiar dacă apar din greșeală în allowlist.

## AI opțional

### Agenți locali cu unelte (Ollama)

Pentru agenți locali disponibili cât timp rulează serviciul, cu scanări pornite manual din interfață:

1. Instalează Ollama din https://ollama.com/download/windows.
2. Descarcă un model local cu suport pentru tools: `ollama pull qwen3:4b-instruct` (aproximativ 2,5 GB).
3. Rulează `./start-local.ps1` din PowerShell în acest folder. Implicit folosește `qwen3:4b-instruct`; alt model: `./start-local.ps1 -Model 'nume:tag'`.
4. Verifică indicatorul de AI local în pagină, apoi pornește o scanare nouă.

Alternativ, dacă Ollama rulează deja:

```powershell
$env:AI_PROVIDER = 'ollama'
$env:OLLAMA_MODEL = 'qwen3:4b-instruct'
node server.mjs
```

Nu este necesară cheie OpenAI. Furnizorul `ollama` nu apelează OpenAI chiar dacă există o cheie în mediu. Se folosește exclusiv API-ul `http://127.0.0.1:11434`, fără redirecturi. Se verifică existența modelului instalat și capabilitatea `tools`; modelele cu nume cloud sau metadate remote sunt refuzate. Dacă modelul nu este disponibil, execuția eșuează explicit, fără trecere automată la scannerul determinist. Descărcarea inițială necesită internet; inferența folosește modelul local.

Pentru selecții de maximum 32 porturi se păstrează ramurile **Agent Web**, **Agent infrastructură**, **Agent date & alte servicii**, fiecare cu unealta `scan_tcp_ports` și maximum 4 runde. Pentru selecții mai mari, **Agent TCP 1…8** primește un lot fix și poate apela numai `scan_assigned_ports({})`, o singură dată, în maximum 3 runde. Nu trimitem modelului o listă cu zeci de mii de porturi și nu facem un apel AI per port. Fiecare conversație este separată și primește un sumar limitat la 32 exemple de porturi deschise, plus totaluri și numărul probelor omise din sumar. Modelul nu are shell și nu poate modifica ținta, lotul, timeoutul sau concurența. Textul modelului nu devine probă de rețea.

Metoda de scanare se alege din interfață și schimbă ce execută unealta agentului, nu comportamentul modelului. Cu **TCP connect**, unealta deschide conexiuni complete (per-port). Cu un motor **nmap** (SYN/Xmas/UDP), fiecare agent folosește `scan_assigned_ports({})` → backendul rulează `nmap` pe lotul fix al agentului; agentul doar autorizează execuția prin tool calling, iar validatorul tot refuză orice argument sau a doua execuție. Flagurile nmap sunt fixe (`<-sS|-sX|-sU> -n -Pn --max-retries N`), fără evaziune, iar ținta și lotul rămân în backend. În modul fără AI, nmap rulează determinist (un proces per lot), fără buclă de agent.

Ramurile sunt programate în paralel cu plafon comun de conexiuni. Planificatorul, analistul și autorul raportului folosesc tot Ollama. Se păstrează rolul agentului pentru fiecare observație și jurnalul cererilor de unelte. Dacă agentul nu scanează tot ce i s-a alocat, raportul este marcat **parțial**, cu acoperirea explicită.

Backendul rămâne disponibil până îl oprești; nu se adaugă scanări periodice sau taskuri de pornire Windows. Ollama păstrează modelul în memorie până la 30 minute după apel; îl poate reîncărca automat la o scanare ulterioară. Nu sunt necesare mai multe copii ale modelului pentru mai mulți agenți.

Rezultatele AI pot conține erori, chiar dacă răspunsul respectă schema JSON. Datele trimise modelelor separă observațiile TCP de ipotezele neverificate despre servicii. Textele AI din interfață și PDF sunt marcate ca necesitând verificare; pentru concluziile experimentului folosiți în primul rând rezultatele uneltelor. Un agent care afirmă ceva fără să apeleze unealta nu adaugă rezultate în tabel.

Referințe: https://docs.ollama.com/capabilities/tool-calling și https://docs.ollama.com/api/chat.

### OpenAI și mod fără AI

Fără cheie, rolurile rulează prin reguli explicite: **nu sunt agenți LLM** și consumul API înregistrat este zero. Pentru AI:

```powershell
$env:OPENAI_API_KEY = 'cheia-ta'
$env:OPENAI_MODEL = 'gpt-4.1-mini'
node server.mjs
```

Cheia este citită din mediu, nu se salvează în proiect și nu ajunge în browser. Nu o includeți în capturi sau Git. IP-ul și rezultatele se trimit către OpenAI când AI este activ. `store:false` este transmis către Responses API; aceasta nu constituie o promisiune generală privind retenția furnizorului.

În modul OpenAI, fluxul rămâne o orchestrare pe roluri cu scanner determinist. Modul Ollama de mai sus adaugă bucla de agent care solicită unealta:

1. **Planificator**: backendul validează ținta și bugetul; un apel AI explică planul fix. Nu poate schimba ținte sau porturi.
2. **Scanner TCP**: unealtă deterministă care execută conexiuni standard în paralel, timeout 1 s și plafon global configurabil de maximum 32 conexiuni. Nu este model AI.
3. **Analist servicii**: sumar determinist și, opțional, interpretare LLM.
4. **Autor raport**: opțional concluzii LLM, apoi generator PDF determinist cu metodologie, rezultate, incertitudini, jurnal și statistici.

Erorile AI sunt vizibile în jurnal și nu anulează observațiile de rețea. Cererile AI au timeout 60 s și se pot anula. Tokenii provin exclusiv din `usage` al răspunsurilor API: input, output, total. Apelurile întrerupte, cu erori sau fără usage pot avea consum neînregistrat; totalul aplicației nu înlocuiește factura furnizorului. Nu estimăm costul în bani. Referință: https://developers.openai.com/api/reference/resources/responses/methods/create

## Cum transformați aplicația într-un experiment de master

Folosiți un host/VM țintă cu servicii cunoscute și loguri firewall disponibile. Salvați configurația și lista de porturi. Rulați același profil cu AI dezactivat și activ, apoi comparați:

- corectitudinea stărilor față de serviciile cunoscute;
- durata, numărul conexiunilor observate și evenimentele din logul firewall;
- precizia afirmațiilor AI și proporția afirmațiilor neconfirmate;
- rata erorilor și utilitatea raportului.

Nu se modifică traficul pentru a evita detecția. AI îmbunătățește interpretarea și documentarea, nu invizibilitatea scanării. Captura temei precizează scanare cu agenți AI; „stealth” este o extensie a ideii, nu o cerință vizibilă în captură.

Conexiunea reușită confirmă doar un port deschis. Numele serviciului este o **ipoteză după port**, nu identificare confirmată. Timeout nu înseamnă sigur filtrat. Nu sunt colectate bannere sau versiuni, nu se verifică UDP, nu se confirmă vulnerabilități. Nu este implementată importarea automată a logurilor firewall. Toate orele din JSON/PDF sunt UTC, iar interfața le afișează local.

## Verificare și date

```powershell
node --test
```

Testele folosesc numai localhost, verifică probe reale pe un listener temporar, restricții de țintă și porturi, protecții origine/Host, API și un PDF real. Rulează testele fără `OPENAI_API_KEY` pentru a nu consuma API. Fișierele JSON sunt păstrate local în `data/` (exclus din Git); conțin IP-uri, rezultate și răspunsuri AI. Nu există autentificare pentru mai mulți utilizatori, iar această versiune trebuie folosită pe calculatorul local.


## Analiză după scanare

Rulează `node evaluate-models.mjs` cu Ollama pornit pentru a compara cele două variante Qwen3 4B instalate. Trei cazuri sintetice verifică dacă modelul distinge o versiune declarată de una necunoscută. Dintre modelele cu trei răspunsuri corecte este ales cel mai rapid pentru interpretare și concluzii. Timpii includ încărcarea. Rezultatul este local în data/report-model.config. Planificarea și uneltele folosesc în continuare modelul configurat la pornire. Acest test mic nu măsoară acuratețea scanării sau calitatea generală a rapoartelor.

În „Ce susțin probele?” poți importa un tablou JSON cu inventar TCP și evenimente normalizate allow/deny. Exemplele sunt în interfață. Importul adaugă date la execuția selectată și actualizează verificările și exporturile. Textele AI originale rămân neschimbate. Sursa și actualitatea inventarului trebuie verificate separat. Nu importa informații confidențiale inutile.

Profilul compară ultimele zece execuții complete pentru aceeași adresă. O adresă realocată poate reprezenta alt sistem. Comparația ignoră stările neconcludente. Filtrul textual verifică doar câteva formulări explicite. Nu există reantrenare, adaptare pentru evitarea detecției sau identificare activă a versiunilor.
