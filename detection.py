from urllib.parse import urlparse

def check_cross_domain(page_url, form_action):
    page_domain = urlparse(page_url).netloc
    form_domain = urlparse(form_action).netloc

    if form_domain != page_domain:
        return "Cross-domain request detected"
    return "Safe"