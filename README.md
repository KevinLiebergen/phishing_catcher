# Phishing Catcher

Catch possible phishing domains in near real time by looking for suspicious TLS certificate issuances reported to the [Certificate Transparency Log (CTL)](https://www.certificate-transparency.org/) via the [CertStream](https://certstream.calidog.io/) API. "Suspicious" issuances are those whose domain name scores beyond a certain threshold based on a configuration file.

This is just a working PoC. Feel free to contribute and tweak the code to fit your needs. 👍

![Screencast of example usage.](https://i.imgur.com/4BGuXkR.gif)

### Installation

The script should work fine using Python2 or Python3. In either case, install the requirements after cloning or downloading the source code:

```sh
pip install -r requirements.txt
```

### Configuration

Phishing Catcher uses a simple YAML configuration file to assign a numeric score for strings that can be found in a TLS certificate's common name or SAN field (i.e., a cert's domain name). The configuration file, [`suspicious.yaml`](suspicious.yaml), ships with sensible defaults, but you can adjust or add to both the strings it contains and the score assigned to each string by editing an override file, [`external.yaml`](external.yaml).

Both the default `suspicious.yaml` and the user-modifiable `external.yaml` configuration files contain two YAML dictionaries: `keywords` and `tlds`. The keys of the dictionaries are the strings and the values are the scores to assign if that string is found in the domain name for an issued certificate. For example:

```yaml
keywords:
    'login': 25
```

Here, a score of `25` is added to the generic keyword `login` when it is found in a TLS certificate domain name. Increasing this value will raise the level of suspicion against domains with the string `login` in them, thus allowing you to subject these certificate issuances to increased scrutiny.

However, in order to be reported as suspicious by Phishing Catcher, the score assigned to a given certificate must meet or exceed (`>=`, "greater than or equal to") the following thresholds:

| Score | Reported as  |
| -----:| ------------ |
|    65 | `Potential`  |
|    80 | `Likely`     |
|    90 | `Suspicious` |

> :bulb: See the `score_domain()` function in the source code for details regarding the scoring algorithm.

### Usage

Once configured to your liking, usage is as simple as running the script:

```
$ ./catch_phishing.py
```

### Example phishing caught

![Paypal Phishing](https://i.imgur.com/AK60EYz.png)

### Phishing catcher in Docker container

If you running MacOs or having a different OS version that would make the installation of phishing_catcher difficult, then having the tool dockerized is one of your options.

```
docker build . -t phishing_catcher
```
![container](https://i.imgur.com/nEo13PH.jpg)

# License

GNU GPLv3

If this tool has been useful for you, feel free to thank me by buying me a coffee.

[![Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://buymeacoff.ee/x0rz)

## CT-log reader (`catch_phishing_ct.py`)

The public CertStream server (`wss://certstream.calidog.io`) no longer streams certificate events, so
`catch_phishing.py` receives nothing. `catch_phishing_ct.py` keeps the scoring (`scoring.py`, extracted from
`catch_phishing.py`, plus `suspicious.yaml`/`external.yaml`) but reads the domains directly from a Certificate
Transparency log over its RFC 6962 HTTP API (`get-sth` + `get-entries`). It needs no external firehose server and
is cron-friendly: it saves the log position it reached in a state file and scores the new certificates each run.

```bash
pip install -r requirements.txt
python catch_phishing_ct.py --min-score 90 --max-entries 20000
python catch_phishing_ct.py --log https://ct.cloudflare.com/logs/nimbus2026 --report-only
```

Domains scoring at or above `--min-score` are written to `ct_hits/score_ge_<n>_<date>.csv`.
