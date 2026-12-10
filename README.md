# Labomgeving Log4Shell-project

Deze map bevat de bestanden om de **geïsoleerde testomgeving** van het Log4Shell-project
(CVE-2021-44228) op te zetten en de proof-of-concept te demonstreren. Alles is bedoeld
voor een **host-only lab**. Er wordt niets buiten het lab getest.

> **Context:** schoolproject OLOD Ethical Hacking. Zie `../CLAUDE.md` en
> `../EH_Projectopdracht.pdf` voor de volledige opdracht en `../NOG EEN KEER RUNBOOK.md`
> voor het stappenplan van de demo.

## Labtopologie

| Rol | IP | Draait |
|---|---|---|
| Ubuntu-victim | `10.10.10.10` | Docker: kwetsbare app + BunkerWeb (WAF) |
| Kali (aanvaller) | `10.10.10.20` | LDAP-server, exfil-ontvanger, HTTP-codebase |
| Suricata | `10.10.10.30` | Passieve mirror vóór de WAF |

Netwerk: host-only `10.10.10.0/24`. Kali gebruikt `victim.lab` via `/etc/hosts`
(de Host-header moet matchen met BunkerWeb `SERVER_NAME`).

## Files explained
### codebase/
De Java-payload voor de RCE-stap. 
Als je de template aanpast voer je dit hieronder uit:
```Shell
sudo apt update && sudo apt install -y default-jdk
cd codebase
javac --release 8 Exploit.java
```

- `Exploit.java.template` — **de bron.** Pas dit bestand aan. Bevat placeholders
  `__EXFIL_URL__` en `__CSV_PATH__`. De `static {}`-blok leest een bestand uit de
  container, base64-encodeert het en POST't het naar de exfil-ontvanger.
- `Exploit.java` — de **gegenereerde** versie met ingevulde waarden. Niet handmatig
  bewerken; wordt door de toolkit uit de template gebouwd en gecompileerd.

De gecompileerde `Exploit.class` wordt via een simpele HTTP-server (poort `8000`)
aangeboden als codebase, zodat de LDAP-Reference ernaar kan verwijzen. Werkt in dit lab
omdat JDK 8u181 < 8u191 (LDAP `trustURLCodebase` staat nog op true).

### docker-compose.yml
Zet de victim-kant op: de kwetsbare webapp
(`christophetd/log4shell-vulnerable-app`, gepind per digest — Log4j 2.14.1, JDK 8u181)
achter **BunkerWeb 1.6.17** (ModSecurity + OWASP CRS) als reverse proxy, met een
MariaDB-backend en de BunkerWeb-UI.

- `SERVER_NAME: victim.lab`, paranoia level 1, rule engine `On`.
- De app krijgt een nep-geheim mee via de env-var `DEMO_SECRET` (voor de exfil-demo —
  geen echte credential).
- `./testdata` wordt read-only in de container gemount op `/opt/testdata`.
- Poorten: `8080/8443` (BunkerWeb HTTP/HTTPS), `7000` (UI), `8081` (directe app-poort,
  bewust aanwezig in deze lab-opstelling).

Starten op de victim-VM:

```bash
docker compose up -d
```

### ldap_rce_server.py
Minimale LDAP-server (standaard poort `1389`) die op een `SearchRequest` een
`javaNamingReference` terugstuurt met `javaCodeBase`, `javaClassName` en `javaFactory`.
Wijst naar een HTTP-codebase (standaard `http://10.10.10.20:8000/`) waar de
gecompileerde `Exploit.class` staat. Logt elke Bind/Search-verbinding met tijdstempel.

```bash
python3 ldap_rce_server.py
```

> De codebase-URL en classnaam staan boven in het script als constanten (`CODEBASE`,
> `CLASS_NAME`). Pas ze aan je eigen IP aan.

### exfil_receiver.py
HTTP-ontvanger op `0.0.0.0:9000`. Vangt de POST van de payload op, base64-decodeert de
body en print de inhoud naar de console. Dient als zichtbaar bewijs dat data de
victim-container heeft verlaten.

```bash
python3 exfil_receiver.py
```

### testdata/klanten.csv
Nep-dataset (verzonnen namen/e-mails/saldo's op `*.example.test`) die binnen de
container op `/opt/testdata/klanten.csv` komt te staan. Dit is het "gevoelige" bestand
dat in de demo geëxfiltreerd wordt.

## Aandachtspunten

- IP-adressen staan nog hardcoded in de scripts en in `Exploit.java` 
## Veiligheid

Uitsluitend voor gebruik in het afgeschermde host-only lab met kwetsbare, bewust
opgezette testcomponenten. Niet richten op systemen die je niet zelf beheert of waarvoor
je geen expliciete toestemming hebt.
