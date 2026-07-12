import argparse
import datetime
import ftplib
import json
import logging
import random
import re
import socket
import struct
import subprocess
import sys
import threading
import time

import requests
from urllib3.exceptions import LocationParseError

try:                 # Python 3
    from urllib.parse import urljoin, urlparse
except ImportError:  # Python 2
    from urlparse import urljoin, urlparse

try:                 # Python 2
    reload(sys)
    sys.setdefaultencoding('latin-1')
except NameError:    # Python 3
    pass


class ProtocolGenerator(object):
    """
    Generates assorted network protocol traffic alongside HTTP crawling.
    Useful for NDR (Network Detection and Response) analysis and testing.
    """

    class ProtocolTimedOut(Exception):
        pass

    def __init__(self, config, start_time):
        self._config = config.get('protocols', {})
        self._start_time = start_time
        self._timeout = config.get('timeout', False)
        self._handlers = []
        self._register_handlers()

    @staticmethod
    def _build_smb2_negotiate_packet():
        dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        client_guid = struct.pack('>IIII', random.randint(0, 0xffffffff),
                                  random.randint(0, 0xffffffff),
                                  random.randint(0, 0xffffffff),
                                  random.randint(0, 0xffffffff))

        header = b'\xfeSMB'
        header += struct.pack('<H', 64)
        header += struct.pack('<H', 0)
        header += struct.pack('<I', 0)
        header += struct.pack('<H', 0)
        header += struct.pack('<H', 1)
        header += struct.pack('<I', 0)
        header += struct.pack('<I', 0)
        header += struct.pack('<Q', 0)
        header += struct.pack('<I', 0)
        header += struct.pack('<I', 0)
        header += struct.pack('<Q', 0)
        header += 16 * b'\x00'

        body = struct.pack('<H', 36)
        body += struct.pack('<H', len(dialects))
        body += struct.pack('<H', 1)
        body += struct.pack('<H', 0)
        body += struct.pack('<I', 0)
        body += client_guid
        body += struct.pack('<I', 0)
        body += struct.pack('<H', 0)
        body += struct.pack('<H', 0)
        for dialect in dialects:
            body += struct.pack('<H', dialect)

        payload = header + body
        nbss = b'\x00' + struct.pack('>I', len(payload))[1:]
        return nbss + payload

    @staticmethod
    def _build_smb1_negotiate_packet():
        dialects = [
            b'PC NETWORK PROGRAM 1.0\x00',
            b'LANMAN1.0\x00',
            b'Windows for Workgroups 3.1a\x00',
            b'NT LM 0.12\x00',
            b'SMB 2.002\x00',
            b'SMB 2.???\x00',
        ]
        dialect_string = b''.join(
            struct.pack('B', len(dialect) - 1) + dialect for dialect in dialects
        )

        smb_header = b'\xffSMB'
        smb_header += struct.pack('B', 0x72)
        smb_header += struct.pack('<I', 0)
        smb_header += struct.pack('B', 0)
        smb_header += struct.pack('B', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<I', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 1)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<I', 0)
        smb_header += struct.pack('<H', len(dialects))
        smb_header += struct.pack('B', 0)
        smb_header += struct.pack('<H', 0)
        smb_header += struct.pack('<H', 0x04b0)
        smb_header += struct.pack('<I', 0)

        payload = smb_header + dialect_string
        nbss = b'\x00' + struct.pack('>I', len(payload))[1:]
        return nbss + payload

    def _smb_negotiate(self):
        protocol_config = self._config.get('smb', {})
        hosts = protocol_config.get('hosts', [])
        if not hosts:
            return

        host = random.choice(hosts)
        port = protocol_config.get('port', 445)
        dialect = protocol_config.get('dialect', 'smb2')
        logging.info("SMB negotiate to {}:{} ({})".format(host, port, dialect))

        if dialect == 'smb1':
            packet = self._build_smb1_negotiate_packet()
        elif dialect == 'both':
            packet = random.choice([
                self._build_smb1_negotiate_packet(),
                self._build_smb2_negotiate_packet(),
            ])
        else:
            packet = self._build_smb2_negotiate_packet()

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(5)
            sock.connect((host, port))
            sock.sendall(packet)
            sock.recv(4096)
        finally:
            sock.close()

    def _register_handlers(self):
        handler_map = (
            ('dns', self._dns_lookup),
            ('icmp', self._icmp_ping),
            ('ftp', self._ftp_session),
            ('smtp', self._smtp_session),
            ('ssh', self._ssh_banner),
            ('ntp', self._ntp_request),
            ('smb', self._smb_negotiate),
            ('tcp', self._tcp_connect),
        )

        for name, handler in handler_map:
            protocol_config = self._config.get(name, {})
            if protocol_config.get('enabled', False):
                self._handlers.append((name, handler))

    def _is_timeout_reached(self):
        if self._timeout is False:
            return False
        end_time = self._start_time + datetime.timedelta(seconds=self._timeout)
        return datetime.datetime.now() >= end_time

    def _sleep(self):
        min_sleep = self._config.get('min_sleep', 1)
        max_sleep = self._config.get('max_sleep', 5)
        time.sleep(random.randrange(min_sleep, max_sleep + 1))

    @staticmethod
    def _encode_dns_name(hostname):
        encoded = b''
        for label in hostname.split('.'):
            encoded += struct.pack('B', len(label)) + label.encode('ascii')
        return encoded + b'\x00'

    def _dns_lookup(self):
        protocol_config = self._config.get('dns', {})
        hosts = protocol_config.get('hosts', [])
        servers = protocol_config.get('servers', ['8.8.8.8', '1.1.1.1'])
        if not hosts:
            return

        hostname = random.choice(hosts)
        dns_server = random.choice(servers)
        transaction_id = random.randint(0, 65535)
        packet = struct.pack('>HHHHHH', transaction_id, 0x0100, 1, 0, 0, 0)
        packet += self._encode_dns_name(hostname)
        packet += struct.pack('>HH', 1, 1)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(5)
            logging.info("DNS query for {} via {}".format(hostname, dns_server))
            sock.sendto(packet, (dns_server, 53))
            sock.recv(512)
        finally:
            sock.close()

    def _icmp_ping(self):
        protocol_config = self._config.get('icmp', {})
        hosts = protocol_config.get('hosts', [])
        if not hosts:
            return

        host = random.choice(hosts)
        logging.info("ICMP ping to {}".format(host))
        command = ['ping', '-c', '1', '-W', '5', host]
        subprocess.call(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def _ftp_session(self):
        protocol_config = self._config.get('ftp', {})
        servers = protocol_config.get('servers', [])
        if not servers:
            return

        server = random.choice(servers)
        logging.info("FTP session to {}".format(server))
        ftp = ftplib.FTP(timeout=5)
        try:
            ftp.connect(server, 21)
            ftp.login()
            ftp.retrlines('LIST')
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()

    def _smtp_session(self):
        protocol_config = self._config.get('smtp', {})
        hosts = protocol_config.get('hosts', [])
        if not hosts:
            return

        host = random.choice(hosts)
        port = protocol_config.get('port', 25)
        logging.info("SMTP session to {}:{}".format(host, port))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(5)
            sock.connect((host, port))
            sock.recv(1024)
            sock.sendall(b'EHLO noisy.local\r\n')
            sock.recv(1024)
        finally:
            sock.close()

    def _ssh_banner(self):
        protocol_config = self._config.get('ssh', {})
        hosts = protocol_config.get('hosts', [])
        if not hosts:
            return

        host = random.choice(hosts)
        port = protocol_config.get('port', 22)
        logging.info("SSH banner grab from {}:{}".format(host, port))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(5)
            sock.connect((host, port))
            sock.recv(1024)
        finally:
            sock.close()

    def _ntp_request(self):
        protocol_config = self._config.get('ntp', {})
        servers = protocol_config.get('servers', [])
        if not servers:
            return

        server = random.choice(servers)
        logging.info("NTP request to {}".format(server))
        packet = b'\x1b' + 47 * b'\x00'
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(5)
            sock.sendto(packet, (server, 123))
            sock.recv(48)
        finally:
            sock.close()

    def _tcp_connect(self):
        protocol_config = self._config.get('tcp', {})
        targets = protocol_config.get('targets', [])
        if not targets:
            return

        target = random.choice(targets)
        host = target['host']
        port = target['port']
        logging.info("TCP connect to {}:{}".format(host, port))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(5)
            sock.connect((host, port))
            if target.get('send'):
                sock.sendall(target['send'].encode('ascii'))
            if target.get('recv', True):
                sock.recv(1024)
        finally:
            sock.close()

    def run(self):
        if not self._config.get('enabled', False) or not self._handlers:
            logging.debug("Protocol generator disabled or no handlers enabled")
            return

        logging.info("Starting protocol traffic generator")
        while True:
            if self._is_timeout_reached():
                logging.info("Protocol generator timeout reached, exiting")
                return

            name, handler = random.choice(self._handlers)
            try:
                handler()
            except Exception as exc:
                logging.debug("Protocol {} failed: {}".format(name, exc))

            self._sleep()


class Crawler(object):
    def __init__(self):
        """
        Initializes the Crawl class
        """
        self._config = {}
        self._links = []
        self._start_time = None

    class CrawlerTimedOut(Exception):
        """
        Raised when the specified timeout is exceeded
        """
        pass

    def _request(self, url):
        """
        Sends a POST/GET requests using a random user agent
        :param url: the url to visit
        :return: the response Requests object
        """
        random_user_agent = random.choice(self._config["user_agents"])
        headers = {'user-agent': random_user_agent}

        response = requests.get(url, headers=headers, timeout=5)

        return response

    @staticmethod
    def _normalize_link(link, root_url):
        """
        Normalizes links extracted from the DOM by making them all absolute, so
        we can request them, for example, turns a "/images" link extracted from https://imgur.com
        to "https://imgur.com/images"
        :param link: link found in the DOM
        :param root_url: the URL the DOM was loaded from
        :return: absolute link
        """
        try:
            parsed_url = urlparse(link)
        except ValueError:
            # urlparse can get confused about urls with the ']'
            # character and thinks it must be a malformed IPv6 URL
            return None
        parsed_root_url = urlparse(root_url)

        # '//' means keep the current protocol used to access this URL
        if link.startswith("//"):
            return "{}://{}{}".format(parsed_root_url.scheme, parsed_url.netloc, parsed_url.path)

        # possibly a relative path
        if not parsed_url.scheme:
            return urljoin(root_url, link)

        return link

    @staticmethod
    def _is_valid_url(url):
        """
        Check if a url is a valid url.
        Used to filter out invalid values that were found in the "href" attribute,
        for example "javascript:void(0)"
        taken from https://stackoverflow.com/questions/7160737
        :param url: url to be checked
        :return: boolean indicating whether the URL is valid or not
        """
        regex = re.compile(
            r'^(?:http|ftp)s?://'  # http:// or https://
            r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|'  # domain...
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...or ip
            r'(?::\d+)?'  # optional port
            r'(?:/?|[/?]\S+)$', re.IGNORECASE)
        return re.match(regex, url) is not None

    def _is_blacklisted(self, url):
        """
        Checks is a URL is blacklisted
        :param url: full URL
        :return: boolean indicating whether a URL is blacklisted or not
        """
        return any(blacklisted_url in url for blacklisted_url in self._config["blacklisted_urls"])

    def _should_accept_url(self, url):
        """
        filters url if it is blacklisted or not valid, we put filtering logic here
        :param url: full url to be checked
        :return: boolean of whether or not the url should be accepted and potentially visited
        """
        return url and self._is_valid_url(url) and not self._is_blacklisted(url)

    def _extract_urls(self, body, root_url):
        """
        gathers links to be visited in the future from a web page's body.
        does it by finding "href" attributes in the DOM
        :param body: the HTML body to extract links from
        :param root_url: the root URL of the given body
        :return: list of extracted links
        """
        pattern = r"href=[\"'](?!#)(.*?)[\"'].*?"  # ignore links starting with #, no point in re-visiting the same page
        urls = re.findall(pattern, str(body))

        normalize_urls = [self._normalize_link(url, root_url) for url in urls]
        filtered_urls = list(filter(self._should_accept_url, normalize_urls))

        return filtered_urls

    def _remove_and_blacklist(self, link):
        """
        Removes a link from our current links list
        and blacklists it so we don't visit it in the future
        :param link: link to remove and blacklist
        """
        self._config['blacklisted_urls'].append(link)
        del self._links[self._links.index(link)]

    def _browse_from_links(self, depth=0):
        """
        Selects a random link out of the available link list and visits it.
        Blacklists any link that is not responsive or that contains no other links.
        Please note that this function is recursive and will keep calling itself until
        a dead end has reached or when we ran out of links
        :param depth: our current link depth
        """
        is_depth_reached = depth >= self._config['max_depth']
        if not len(self._links) or is_depth_reached:
            logging.debug("Hit a dead end, moving to the next root URL")
            # escape from the recursion, we don't have links to continue or we have reached the max depth
            return

        if self._is_timeout_reached():
            raise self.CrawlerTimedOut

        random_link = random.choice(self._links)
        try:
            logging.info("Visiting {}".format(random_link))
            sub_page = self._request(random_link).content
            sub_links = self._extract_urls(sub_page, random_link)

            # sleep for a random amount of time
            time.sleep(random.randrange(self._config["min_sleep"], self._config["max_sleep"]))

            # make sure we have more than 1 link to pick from
            if len(sub_links) > 1:
                # extract links from the new page
                self._links = self._extract_urls(sub_page, random_link)
            else:
                # else retry with current link list
                # remove the dead-end link from our list
                self._remove_and_blacklist(random_link)

        except requests.exceptions.RequestException:
            logging.debug("Exception on URL: %s, removing from list and trying again!" % random_link)
            self._remove_and_blacklist(random_link)

        self._browse_from_links(depth + 1)

    def load_config_file(self, file_path):
        """
        Loads and decodes a JSON config file, sets the config of the crawler instance
        to the loaded one
        :param file_path: path of the config file
        :return:
        """
        with open(file_path, 'r') as config_file:
            config = json.load(config_file)
            self.set_config(config)

    def set_config(self, config):
        """
        Sets the config of the crawler instance to the provided dict
        :param config: dict of configuration options, for example:
        {
            "root_urls": [],
            "blacklisted_urls": [],
            "click_depth": 5
            ...
        }
        """
        self._config = config

    def set_option(self, option, value):
        """
        Sets a specific key in the config dict
        :param option: the option key in the config, for example: "max_depth"
        :param value: value for the option
        """
        self._config[option] = value

    def _is_timeout_reached(self):
        """
        Determines whether the specified timeout has reached, if no timeout
        is specified then return false
        :return: boolean indicating whether the timeout has reached
        """
        is_timeout_set = self._config["timeout"] is not False  # False is set when no timeout is desired
        end_time = self._start_time + datetime.timedelta(seconds=self._config["timeout"])
        is_timed_out = datetime.datetime.now() >= end_time

        return is_timeout_set and is_timed_out

    def crawl(self):
        """
        Collects links from our root urls, stores them and then calls
        `_browse_from_links` to browse them
        """
        self._start_time = datetime.datetime.now()

        while True:
            url = random.choice(self._config["root_urls"])
            try:
                body = self._request(url).content
                self._links = self._extract_urls(body, url)
                logging.debug("found {} links".format(len(self._links)))
                self._browse_from_links()

            except requests.exceptions.RequestException:
                logging.warn("Error connecting to root url: {}".format(url))
                
            except MemoryError:
                logging.warn("Error: content at url: {} is exhausting the memory".format(url))

            except LocationParseError:
                logging.warn("Error encountered during parsing of: {}".format(url))

            except self.CrawlerTimedOut:
                logging.info("Timeout has exceeded, exiting")
                return

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--log', metavar='-l', type=str, help='logging level', default='info')
    parser.add_argument('--config', metavar='-c', required=True, type=str, help='config file')
    parser.add_argument('--timeout', metavar='-t', required=False, type=int,
                        help='for how long the crawler should be running, in seconds', default=False)
    parser.add_argument('--protocols-only', action='store_true',
                        help='only generate protocol traffic, skip HTTP crawling')
    parser.add_argument('--no-protocols', action='store_true',
                        help='disable protocol traffic generation')
    args = parser.parse_args()

    level = getattr(logging, args.log.upper())
    logging.basicConfig(level=level)

    crawler = Crawler()
    crawler.load_config_file(args.config)

    if args.timeout:
        crawler.set_option('timeout', args.timeout)

    start_time = datetime.datetime.now()
    protocol_thread = None

    if not args.no_protocols:
        protocol_generator = ProtocolGenerator(crawler._config, start_time)
        protocol_thread = threading.Thread(target=protocol_generator.run)
        protocol_thread.daemon = True
        protocol_thread.start()

    if not args.protocols_only:
        crawler.crawl()
    elif protocol_thread:
        while protocol_thread.is_alive():
            protocol_thread.join(1)


if __name__ == '__main__':
    main()
