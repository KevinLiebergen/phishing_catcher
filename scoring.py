#!/usr/bin/env python3
"""
Domain scoring of phishing_catcher, factored out of catch_phishing.py so it can be reused without the certstream
dependency (catch_phishing.py imports certstream and tqdm, which the CT-log reader does not need).

entropy() and score_domain() are copied verbatim from the original catch_phishing.py; score_domain() reads the
module global `suspicious`, which load_suspicious() fills from suspicious.yaml (and external.yaml).
"""
import math
import os
import re

import yaml
from Levenshtein import distance
from tld import get_tld

from confusables import unconfuse

HERE = os.path.dirname(os.path.abspath(__file__))
suspicious = {"tlds": [], "keywords": {}}


def load_suspicious():
    """Load suspicious.yaml (+ external.yaml) into the module global, as catch_phishing.py's __main__ does."""
    global suspicious
    with open(os.path.join(HERE, "suspicious.yaml")) as f:
        data = yaml.safe_load(f)
    ext_path = os.path.join(HERE, "external.yaml")
    if os.path.exists(ext_path):
        with open(ext_path) as f:
            external = yaml.safe_load(f) or {}
        if external.get("override_suspicious.yaml") is True:
            data = external
        elif external.get("keywords"):
            data["keywords"].update(external["keywords"])
    suspicious = data
    return suspicious


def entropy(string):
    """Calculates the Shannon entropy of a string"""
    prob = [float(string.count(c)) / len(string) for c in dict.fromkeys(list(string))]
    entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
    return entropy


def score_domain(domain):
    """Score `domain`.

    The highest score, the most probable `domain` is a phishing site.
    """
    score = 0
    for t in suspicious['tlds']:
        if domain.endswith(t):
            score += 20

    if domain.startswith('*.'):
        domain = domain[2:]

    try:
        res = get_tld(domain, as_object=True, fail_silently=True, fix_protocol=True)
        domain = '.'.join([res.subdomain, res.domain])
    except Exception:
        pass

    score += int(round(entropy(domain) * 10))

    domain = unconfuse(domain)

    words_in_domain = re.split(r"\W+", domain)

    if words_in_domain[0] in ['com', 'net', 'org']:
        score += 10

    for word in suspicious['keywords']:
        if word in domain:
            score += suspicious['keywords'][word]

    for key in [k for (k, s) in suspicious['keywords'].items() if s >= 70]:
        for word in [w for w in words_in_domain if w not in ['email', 'mail', 'cloud']]:
            if distance(str(word), str(key)) == 1:
                score += 70

    if 'xn--' not in domain and domain.count('-') >= 4:
        score += domain.count('-') * 3

    if domain.count('.') >= 3:
        score += domain.count('.') * 3

    return score
