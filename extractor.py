import re
from urllib.parse import urlparse
import whois
import requests
from bs4 import BeautifulSoup
from datetime import datetime
import socket

def is_ip_address(domain):
    try:
        socket.inet_aton(domain)
        return True
    except:
        return False

def get_features(url):
    features = []
    
    # Add http if missing
    if not re.match(r"^https?", url):
        url = "http://" + url

    try:
        # Fast timeout (3s) to prevent hanging
        response = requests.get(url, timeout=3)
        soup = BeautifulSoup(response.content, 'html.parser')
        domain = urlparse(url).netloc
    except:
        response = None
        soup = None
        domain = urlparse(url).netloc

    # 1. SSLfinal_State
    if url.startswith("https"):
        features.append(1)
    else:
        features.append(-1)

    # 2. URL_of_Anchor
    if soup:
        anchors = soup.find_all('a', href=True)
        total = len(anchors)
        unsafe = 0
        for tag in anchors:
            href = tag['href']
            # Check if link points to a different domain
            if domain not in href and not href.startswith('/') and not href.startswith('#'):
                unsafe += 1
        
        if total != 0:
            percentage = unsafe / total
            if percentage < 0.31: features.append(1)
            elif percentage < 0.67: features.append(0)
            else: features.append(-1)
        else:
            features.append(0)
    else:
        features.append(-1) # Site unreachable

    # 3. Prefix_Suffix
    if is_ip_address(domain):
        features.append(-1)
    elif '-' in domain:
        features.append(-1)
    else:
        features.append(1)

    # 4. Domain_registeration_length
    if is_ip_address(domain):
        features.append(-1)
    else:
        try:
            w = whois.whois(domain)
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            
            if creation_date:
                today = datetime.now()
                age = (today - creation_date).days
                if age >= 365:
                    features.append(1) # Older than 1 year is safe
                else:
                    features.append(-1) # New domain is suspicious
            else:
                features.append(-1)
        except:
            features.append(-1)

    return [features]