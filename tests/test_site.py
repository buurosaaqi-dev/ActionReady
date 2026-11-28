from html.parser import HTMLParser
from pathlib import Path
import unittest

class Document(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.tags = []
    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        attrs = dict(attrs)
        if 'href' in attrs:
            self.links.append(attrs['href'])

class SiteTests(unittest.TestCase):
    def test_site_assets(self):
        root = Path(__file__).resolve().parents[1] / 'docs'
        parser = Document()
        parser.feed((root / 'index.html').read_text(encoding='utf-8'))
        self.assertIn('h1', parser.tags)
        self.assertNotIn('script', parser.tags)
        for link in parser.links:
            if not link.startswith(('https://', '#')):
                self.assertTrue((root / link).is_file(), link)
        self.assertIn('style.css', parser.links)

    def test_app_install_and_demo_links(self):
        root = Path(__file__).resolve().parents[1]
        url = 'https://github.com/apps/actionready-security/installations/new'
        parser = Document()
        page = (root / 'docs/index.html').read_text(encoding='utf-8')
        parser.feed(page)
        self.assertIn(url, parser.links)
        self.assertIn(url, (root / 'README.md').read_text(encoding='utf-8'))
        self.assertIn('#local-demo', parser.links)
        self.assertIn('id="local-demo"', page)
