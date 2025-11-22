# scanner/urls.py
from django.urls import path
from . import views

urlpatterns = [
    path('', views.home_view, name='home'),
    path('scan/start/', views.start_scan_view, name='start_scan'),
    path('scan/crawl/', views.crawl_scan_view, name='crawl_scan'),
    path('scan/vuln/', views.vuln_scan_view, name='vuln_scan'),
    path('generate-pdf/', views.generate_pdf_report, name='generate_pdf'),
    path('scan/subdomains/', views.subdomain_scan_view, name='subdomain_scan'), # <-- KU DAR KAN
    path('generate-pdf/', views.generate_pdf_report, name='generate_pdf'),
    path('scan/subdomains/', views.subdomain_scan_view, name='subdomain_scan'),
    path('scan/hidden-files/', views.hidden_file_scan_view, name='hidden_file_scan'), # <-- KU DAR KAN
    path('generate-pdf/', views.generate_pdf_report, name='generate_pdf'),
]
