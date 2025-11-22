# BaareWeb - Baaraha Amniga Website-yada

**BaareWeb** waa web  loo dhisay waxbarasho ahaan si loo baro aasaaska amniga website-yada. Wuxuu awood u leeyahay inuu sameeyo baaritaano kala duwan si loo helo macluumaad guud iyo nuglaanshooyin aasaasi ah oo ku jira website-yada.

Mashruucan wwaxaa lagu dhisay Django, html , css, Bootstrap, iyo JavaScript.

---

## Awoodaha  (Features)

-   **Macluumaadka Guud:** Wuxuu soo saaraa macluumaadka aasaasiga ah sida IP Address-ka iyo cinwaanka bogga.
-   **Baarista Subdomains:** Wuxuu isku dayaa inuu helo subdomains-ka caadiga ah ee la isticmaalo "magacyada uu raadinaayo waad ku darsan kartaa.
-   **Baarista Faylasha Qarsoon:** Wuxuu isku dayaa inuu helo faylal iyo folder-o qarsoon oo caadi ah "magacyada uu baarayo adigana waad ku darsan kartaa.
-   **Baarista Link-yada (Crawling):** Wuxuu sahamiyaa website-ka si uu u soo saaro dhammaan link-yada iyo parameters-ka ku jira .
-   **Baarista Nuglaanshaha:** Wuxuu sameeyaa baaritaano aasaasi ah oo loogu talagalay:
    -   Cross-Site Scripting (XSS)
    -   SQL Injection (SQLi)
    -   Directory Traversal
-   **Warbixin PDF:** Wuxuu soo saaraa warbixin PDF ah oo faahfaahsan oo lagu soo koobayo dhammaan natiijooyinka.
-   **Muuqaal Casri ah:** Wuxuu leeyahay muuqaal "Dark Theme" ah oo professional ah.

---

## Sida Loo Rakibo (Installation)

1.  **Clone repository-ga:**
    ```bash
    git clone <https://github.com/Ruushy/BaareWeb.git>
    cd BaareWeb
    ```

2.  **Samee oo Activate garee Virtual Environment:**
    ```bash
    python -m venv venv
    # Windows
    venv\Scripts\activate
    # macOS/Linux
    source venv/bin/activate
    ```

3.  **Rakib dependencies-ka:**
    ```bash
    pip install -r requirements.txt
    ```

4.  **Samee Database-ka:**
    ```bash
    python manage.py migrate
    ```

5.  **Kici server-ka:**
    ```bash
    python manage.py runserver
    ```

6.  Fur browser-kaaga oo booqo `http://127.0.0.1:8000/`.

---
# demo : https://www.youtube.com/watch?v=1dV6Vu4RO04
