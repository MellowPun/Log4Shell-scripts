# Labomgeving Log4Shell-project

Deze map bevat de bestanden om de **geïsoleerde testomgeving** van het Log4Shell-project
(CVE-2021-44228) op te zetten en de proof-of-concept te demonstreren. Alles is bedoeld
voor een **host-only lab**. Er wordt niets buiten het lab getest.
## Labtopologie

| Rol | IP | Draait |
|---|---|---|
| Ubuntu-victim | `10.10.10.10` | Docker: kwetsbare app + BunkerWeb (WAF) |
| Kali (aanvaller) | `10.10.10.20` | LDAP-server, exfil-ontvanger, HTTP-codebase |
| Suricata | `10.10.10.30` | Passieve mirror vóór de WAF |

Netwerk: host-only `10.10.10.0/24`. Kali gebruikt `victim.lab` via `/etc/hosts`
(de Host-header moet matchen met BunkerWeb `SERVER_NAME`).

## Verkeersflow van de aanval

```mermaid
flowchart LR
    subgraph KALI["Kali — aanvaller (10.10.10.20)"]
        CURL["curl<br/>JNDI-payload in<br/>X-Api-Version header"]
        LDAP["LDAP-server :1389<br/>ldap_rce_server.py"]
        HTTP["HTTP-codebase :8000<br/>Exploit.class"]
        EXFIL["exfil-ontvanger :9000<br/>exfil_receiver.py"]
    end

    subgraph VICTIM["Ubuntu-victim (10.10.10.10)"]
        WAF["BunkerWeb WAF :8080<br/>ModSecurity + OWASP CRS"]
        APP["victim-app<br/>Log4j 2.14.1 · JDK 8u181"]
    end

    SUR["Suricata (10.10.10.30)<br/>passieve mirror"]

    CURL -->|"1 · HTTP-request met payload"| WAF
    WAF -->|"2 · reverse proxy (indien niet geblokkeerd)"| APP
    APP -->|"3 · JNDI lookup"| LDAP
    LDAP -->|"4 · Reference → codebase-URL"| APP
    APP -->|"5 · GET Exploit.class"| HTTP
    APP -->|"6 · POST base64(klanten.csv)"| EXFIL

    WAF -. "mirror: inbound HTTP" .-> SUR
    APP -. "mirror: uitgaande LDAP-callback" .-> SUR
```

De flow in woorden:

1. **Kali → WAF** — `curl` stuurt een request waarin de JNDI-payload in de
   `X-Api-Version`-header zit.
2. **WAF → app** — BunkerWeb proxyt door naar de kwetsbare app. Staat de rule engine op
   blocking, dan wordt de request hier met een **403** tegengehouden en stopt de keten.
3. **app → LDAP** — Log4j evalueert de `${jndi:ldap://...}`-lookup en verbindt met de
   LDAP-server op Kali.
4. **LDAP → app** — de server antwoordt met een `javaNamingReference` die naar de
   HTTP-codebase wijst.
5. **app → HTTP** — de app haalt `Exploit.class` op bij de codebase-server.
6. **app → exfil** — het `static {}`-blok van de class leest `klanten.csv` uit de
   container en POST't de base64-inhoud naar de exfil-ontvanger.

> Let op: alleen de **inkomende** stap 1 loopt via de WAF. De uitgaande callbacks
> (stappen 3, 5 en 6) verlaten de container rechtstreeks naar Kali en passeren BunkerWeb
> niet — egress wordt in deze opstelling niet gefilterd. **Suricata** zit als passieve
> mirror vóór de WAF en ziet zowel het inkomende HTTP-verkeer als de uitgaande
> LDAP-callback, en alarmeert daarop.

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
