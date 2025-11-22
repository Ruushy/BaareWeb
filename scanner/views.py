# scanner/views.py

from django.shortcuts import render
from django.http import JsonResponse, HttpResponse
from django.template.loader import get_template
from xhtml2pdf import pisa
from urllib.parse import urlparse, urljoin, parse_qs
import socket
import whois
import datetime
import json
import time

# Selenium imports
from selenium import webdriver
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.chrome.options import Options
from webdriver_manager.chrome import ChromeDriverManager
from selenium.common.exceptions import WebDriverException

# Requests library
import requests
from bs4 import BeautifulSoup

# ==============================================================================
# HABKA ISKU-DHA FAN (HYBRID FETCHER )
# ==============================================================================

def fetch_page_source(url):
    """
    Isku day inuu bogga ku soo qaado 'requests'. Haddii uu fashilmo, isticmaal 'Selenium'.
    Wuxuu soo celiyaa (page_source, final_url, 'requests' ama 'selenium').
    """
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.102 Safari/537.36'}
    
    # Tallaabada 1: Isku day 'requests' (degdeg badan)
    try:
        response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
        response.raise_for_status() # Hubi haddii ay jirto cilad HTTP (sida 403, 500)
        if "text/html" in response.headers.get("Content-Type", ""):
            # Hubi haddii ay jirto calaamad anti-bot ah
            if "Cloudflare" in response.text and "Checking your browser" in response.text:
                raise requests.exceptions.RequestException("Cloudflare anti-bot page detected.")
            return response.text, response.url, 'requests'
    except requests.exceptions.RequestException:
        # Haddii 'requests' fashilmo, u gudub Selenium
        pass

    # Tallaabada 2: Isticmaal 'Selenium' (awood badan laakiin gaabis ah)
    driver = None
    try:
        chrome_options = Options()
        chrome_options.add_argument("--headless")
        chrome_options.add_argument("--no-sandbox")
        chrome_options.add_argument("--disable-dev-shm-usage")
        chrome_options.add_argument(f"user-agent={headers['User-Agent']}")
        service = ChromeService(ChromeDriverManager().install())
        driver = webdriver.Chrome(service=service, options=chrome_options)
        driver.set_page_load_timeout(20)
        driver.get(url)
        time.sleep(3) # Sii waqti si JavaScript-ka anti-bot uu u shaqeeyo
        return driver.page_source, driver.current_url, 'selenium'
    except WebDriverException:
        return None, url, 'failed'
    finally:
        if driver:
            driver.quit()

# ==============================================================================
# SHAQOOYINKA BAARISTA (WALI SIDII HORE)
# Hadda waxaan dib u soo celinaynaa awooddii buuxday ee baaritaanka nuglaanshaha
# ==============================================================================

def get_target_info_data(url):
    try:
        if not url.startswith('http' ): url = 'https://' + url
        page_source, final_url, method = fetch_page_source(url )
        if not page_source:
            return None, "Bogga lama soo qaadi karin xitaa Selenium."
        
        parsed_url = urlparse(final_url)
        domain = parsed_url.netloc
        ip_address = socket.gethostbyname(domain)
        soup = BeautifulSoup(page_source, 'lxml')
        page_title = soup.title.string if soup.title else "Lama Helin Cinwaan"

        info = {
            'target_url': final_url, 'ip_address': ip_address, 'status_code': 200,
            'page_title': page_title, 'fetch_method': method
        }
        return info, None
    except Exception as e:
        return None, f"Cilad guud: {e}"

def crawl_and_find_params_data(target_url, max_urls=15):
    urls_to_visit, visited_urls, discovered_params = {target_url}, set(), set()
    base_domain = urlparse(target_url).netloc.replace('www.', '')
    
    while urls_to_visit and len(visited_urls) < max_urls:
        url = urls_to_visit.pop()
        if url in visited_urls: continue
        
        page_source, final_url, _ = fetch_page_source(url)
        if not page_source: continue
        
        visited_urls.add(final_url)
        params = parse_qs(urlparse(final_url).query)
        for param in params: discovered_params.add(param)
        
        soup = BeautifulSoup(page_source, 'lxml')
        for a_tag in soup.find_all('a', href=True):
            href = a_tag.get('href')
            if href and not href.startswith(('#', 'mailto:', 'tel:', 'javascript:')):
                full_url = urljoin(final_url, href)
                if urlparse(full_url).netloc.replace('www.', '') == base_domain:
                    urls_to_visit.add(full_url)
                    
    return sorted(list(visited_urls)), sorted(list(discovered_params))

def run_vulnerability_scans_data(urls, params):
    # Kani waa koodkii hore ee awoodda badnaa, hadda dib ayaan u soo celinay
    # ... (Koodka function-kan waa sidii hore ee Tallaabada 14, waxba iskama beddelin) ...
    results = []
    vulnerabilities = {
        "Cross-Site Scripting (XSS)": {
            "payloads": ["<script>alert('BaareWebXSS')</script>", "<img src=x onerror=alert('XSS')>", "%3Cscript%3Ealert('XSS')%3C/script%3E"],
            "indicators": ["<script>alert('BaareWebXSS')", "onerror=alert('XSS')"]
        },
        "SQL Injection (SQLi)": {
            "payloads": ["' OR '1'='1", "1' OR '1'='1' --", "' AND SLEEP(5) --"],
            "indicators": ["sql syntax", "mysql", "unclosed quotation", "syntax error"]
        },
        "Directory Traversal": {
            "payloads": ["../../../../etc/passwd", "..%2F..%2F..%2Fetc%2Fpasswd"],
            "indicators": ["root:x:0:0", "[fonts]"]
        }
    }
    urls_to_test = {url for url in urls if '?' in url and any(p in url for p in params)}
    if not urls_to_test and urls: urls_to_test.add(list(urls)[0])
    for vuln_type, details in vulnerabilities.items():
        is_vulnerable_found = False
        for url in urls_to_test:
            if is_vulnerable_found: break
            url_base = url.split('?')[0]
            url_params = parse_qs(urlparse(url).query)
            for param_key in url_params:
                if is_vulnerable_found: break
                for payload in details["payloads"]:
                    test_params = url_params.copy()
                    test_params[param_key] = payload
                    test_url = f"{url_base}?{'&'.join([f'{k}={v[0]}' for k, v in test_params.items()])}"
                    try:
                        start_time = datetime.datetime.now()
                        response = requests.get(test_url, headers={'User-Agent': 'BaareWeb/1.0'}, timeout=10)
                        duration = (datetime.datetime.now() - start_time).total_seconds()
                        if "SLEEP(5)" in payload and duration >= 5:
                            results.append({"type": vuln_type, "status": "Vulnerable", "url": test_url, "payload": payload, "indicator": f"Delayed response ({duration:.2f}s)"})
                            is_vulnerable_found = True; break
                        for indicator in details["indicators"]:
                            if indicator.lower() in response.text.lower():
                                results.append({"type": vuln_type, "status": "Vulnerable", "url": test_url, "payload": payload, "indicator": indicator})
                                is_vulnerable_found = True; break
                    except requests.RequestException: continue
        if not is_vulnerable_found:
            results.append({"type": vuln_type, "status": "Not Found"})
    return results

# scanner/views.py

# ... (meel ka hooseysa function-ka run_vulnerability_scans_data) ...

def find_subdomains_data(domain):
    """
    Wuxuu isku dayaa inuu helo subdomains jira isagoo isticmaalaya liis caadi ah.
    """
    found_subdomains = []
    # Liis gaaban oo subdomains caadi ah. Mustaqbalka, tan waxaan ka dhigi karnaa mid weyn.
    common_subdomains = [
        'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2', 'admin',
        'blog', 'shop', 'api', 'dev', 'staging', 'test', 'uat', 'vpn', 'm', 'support',
        'portal', 'cpanel', 'autodiscover', 'owa', 'files', 'docs', 'news'
    ]

    for sub in common_subdomains:
        subdomain_url = f"{sub}.{domain}"
        try:
            # Isku day inaad hesho IP address-ka. Haddii uu guuleysto, subdomain-ku waa jiraa.
            ip_address = socket.gethostbyname(subdomain_url)
            found_subdomains.append({'subdomain': subdomain_url, 'ip': ip_address})
        except socket.error:
            # Haddii cilad timaado, macnaheedu waa subdomain-kaas ma jiro.
            continue
            
    return found_subdomains

# scanner/views.py

# ... (meel ka hooseysa vuln_scan_view) ...

def subdomain_scan_view(request):
    """View-ga baaraya subdomains-ka (AJAX)."""
    target_url = request.session.get('target_url')
    if not target_url:
        return JsonResponse({'error': 'Fadlan bilow baaris guud marka hore.'}, status=400)
    
    domain = urlparse(target_url).netloc.replace('www.', '')
    subdomains = find_subdomains_data(domain)
    
    # Keydi natiijada si loogu daro warbixinta PDF
    request.session['found_subdomains'] = subdomains
    
    return JsonResponse({'found_subdomains': subdomains})

# scanner/views.py

# ... (meel ka hooseysa function-ka find_subdomains_data) ...

def find_hidden_files_data(target_url):
    """
    Wuxuu isku dayaa inuu helo faylal iyo folder-o qarsoon oo caadi ah.
    """
    found_paths = []
    # Liis gaaban oo tijaabo ah. Mustaqbalka, tan waa la weynayn karaa.
    common_paths = [
        # Folders
        'admin', 'dashboard', 'login', 'administrator', 'panel', 'uploads',
        'test', 'backup', 'temp', 'tmp',
        # Faylasha qaabeynta
        '.env', 'config.php', 'config.json', 'settings.py', 'web.config',
        # Kaydka Koodka
        '.git/config', '.svn/entries',
        # Faylasha Log-ga iyo Kaydka
        'error_log', 'error.log', 'backup.zip', 'site.zip', 'database.sql'
    ]

    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.102 Safari/537.36'}

    for path in common_paths:
        # Hubi inaanan ku darin slash dheeri ah haddii URL-ku ku dhammaado slash
        url_to_check = urljoin(target_url + '/', path)
        
        try:
            # Waxaan isticmaalaynaa HEAD request si aan u yareyno taraafikada.
            # HEAD wuxuu soo qaadaa oo keliya headers-ka, ma soo qaado nuxurka bogga.
            response = requests.head(url_to_check, headers=headers, timeout=5, allow_redirects=True)
            
            # Haddii status code-ku yahay mid guul ah (sida 200), macnaheedu waa waa la helay.
            # Waxaan sidoo kale ka fogaanaynaa 404 (Not Found).
            if response.status_code != 404:
                found_paths.append({'path': url_to_check, 'status': response.status_code})
        except requests.RequestException:
            continue
            
    return found_paths
# scanner/views.py

# ... (meel ka hooseysa subdomain_scan_view) ...

def hidden_file_scan_view(request):
    """View-ga baaraya faylasha qarsoon (AJAX)."""
    target_url = request.session.get('target_url')
    if not target_url:
        return JsonResponse({'error': 'Fadlan bilow baaris guud marka hore.'}, status=400)
    
    hidden_files = find_hidden_files_data(target_url)
    
    request.session['found_hidden_files'] = hidden_files
    
    return JsonResponse({'found_hidden_files': hidden_files})



# ==============================================================================
# VIEWS (SIDII HORE)
# ==============================================================================
# Views-ka intiisa kale waa sidii hore, wax isbeddel ah kuma jiro
def home_view(request):
    return render(request, 'scanner/home.html')

def start_scan_view(request):
    if request.method == 'POST':
        data = json.loads(request.body)
        target_url = data.get('url')
        info, error = get_target_info_data(target_url)
        if error: return JsonResponse({'error': error}, status=500)
        request.session['target_url'] = info['target_url']
        return JsonResponse({'info': info})
    return JsonResponse({'error': 'POST required.'}, status=405)

def crawl_scan_view(request):
    target_url = request.session.get('target_url')
    if not target_url: return JsonResponse({'error': 'Scan aan la helin.'}, status=400)
    links, params = crawl_and_find_params_data(target_url)
    request.session['found_links'] = links
    request.session['found_params'] = params
    return JsonResponse({'found_links': links, 'found_params': params})

def vuln_scan_view(request):
    found_links = request.session.get('found_links')
    found_params = request.session.get('found_params')
    if not found_links: return JsonResponse({'error': 'Fadlan samee baarista link-yada marka hore.'}, status=400)
    vuln_results = run_vulnerability_scans_data(found_links, found_params)
    request.session['vuln_results'] = vuln_results
    return JsonResponse({'vuln_results': vuln_results})



def generate_pdf_report(request):
    """View-ga soo saaraya warbixinta PDF ee la hagaajiyey."""
    
    # Soo uruuri dhammaan xogta session-ka
    target_url = request.session.get('target_url')
    if not target_url:
        return HttpResponse("Lama helin natiijo baaris. Fadlan baaris samee marka hore.")

    # Si loo hubiyo inaan hayno xogtii ugu dambeysay, dib ayaan u soo qaadaynaa macluumaadka guud
    info, _ = get_target_info_data(target_url)

    vuln_results = request.session.get('vuln_results', [])
    
    # Soo koobidda nuglaanshaha
    vulnerable_count = sum(1 for r in vuln_results if r.get('status') == 'Vulnerable')

    context = {
        'info': info,
        'found_subdomains': request.session.get('found_subdomains'),
        'found_hidden_files': request.session.get('found_hidden_files'),
        'found_links': request.session.get('found_links'),
        'found_params': request.session.get('found_params'),
        'vuln_results': vuln_results,
        'vulnerable_count': vulnerable_count, # Ku dar tirada nuglaanshaha
        'scan_date': datetime.datetime.now(), # Ku dar taariikhda hadda
    }

    template = get_template('scanner/report_template.html')
    html = template.render(context)
    
    response = HttpResponse(content_type='application/pdf')
    # Magac fayl oo fiican
    domain_name = urlparse(target_url).netloc
    response['Content-Disposition'] = f'attachment; filename="BaareWeb_Report_{domain_name}.pdf"'
    
    # Samee PDF-ka
    pisa_status = pisa.CreatePDF(html, dest=response)
    
    if pisa_status.err:
        return HttpResponse('Cilad ayaa ka dhacday samaynta PDF-ka.')
    
    return response

