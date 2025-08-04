#!/usr/bin/env python3
"""
  __                      __                         __      
 / /____ ____ __ _  ___  / /____ _    ___  _______  / /  ___ 
/ __/ _ `(_-</  ' \/ _ \/ __/ _ `/   / _ \/ __/ _ \/ _ \/ -_)
\__/\_,_/___/_/_/_/\___/\__/\_,_/___/ .__/_/  \___/_.__/\__/ 
                               /___/_/                       

A script for probing the local network in an attempt to find
any devices which are running the Tasmota firmware. 

Created largely by a conversation with claude.ai by 
Mark VandeWettering.  It feels like it's at least twice
as long as it needs to be, but it does seem to work 
reasonably well.   I suspect that there is a simpler 
but still reliable way that I could probe for such devices,
but...

I would also add that my testing for the mdns functionality
never seemed to yield any results.  I'm unfamiliar with 
MDNS, so haven't delved into it much, or even asked claude.ai
what might be reasonable to check, but that will come later.
"""


import requests
import socket
import threading
import time
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import ipaddress
from urllib.parse import urlparse
from zeroconf import ServiceBrowser, Zeroconf, ServiceListener
import sys

class TasmotaDiscovery:
    def __init__(self, timeout=3, threads=50):
        self.timeout = timeout
        self.threads = threads
        self.found_devices = []
        
    def get_local_network(self):
        """Get the local network range"""
        try:
            # Get local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            # Assume /24 subnet (common for home networks)
            network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            return network, local_ip
        except Exception as e:
            print(f"Error getting local network: {e}")
            return None, None
    
    def check_tasmota_device(self, ip):
        """Check if an IP address is running Tasmota firmware"""
        try:
            # First, try the most specific Tasmota endpoints
            tasmota_specific_endpoints = [
                '/cm?cmnd=Status',
                '/cm?cmnd=Status%200',
                '/cm?cmnd=DeviceName'
            ]
            
            # Check Tasmota-specific endpoints first
            for endpoint in tasmota_specific_endpoints:
                try:
                    url = f"http://{ip}{endpoint}"
                    response = requests.get(url, timeout=self.timeout)
                    
                    if response.status_code == 200:
                        content = response.text.lower()
                        
                        # Strong Tasmota indicators in JSON responses
                        strong_indicators = [
                            '"status"',
                            '"statusnet"',
                            '"statussts"',
                            '"module"',
                            '"friendlyname"',
                            '"devicename"',
                            '"version"',
                            '"builddatetime"',
                            '"core"',
                            '"sdk"'
                        ]
                        
                        # If we get a valid response with Tasmota-specific JSON structure
                        if any(indicator in content for indicator in strong_indicators):
                            try:
                                # Try to parse as JSON to confirm it's a proper Tasmota response
                                json_data = response.json()
                                if any(key in json_data for key in ['Status', 'StatusNET', 'StatusSTS', 'DeviceName']):
                                    device_info = self.get_device_info(ip)
                                    return device_info
                            except:
                                pass
                        
                except requests.exceptions.RequestException:
                    continue
            
            # If specific endpoints fail, check general endpoints but with stricter validation
            general_endpoints = ['/in', '/']
            
            for endpoint in general_endpoints:
                try:
                    url = f"http://{ip}{endpoint}"
                    response = requests.get(url, timeout=self.timeout)
                    
                    if response.status_code == 200:
                        content = response.text.lower()
                        headers = {k.lower(): v.lower() for k, v in response.headers.items()}
                        
                        # Check for TP-Link and other router indicators (exclude these)
                        router_indicators = [
                            'tp-link',
                            'tplink',
                            'netgear',
                            'linksys',
                            'asus',
                            'dlink',
                            'd-link',
                            'router',
                            'wireless router',
                            'access point',
                            'login.htm',
                            'userRpm',
                            'login.cgi',
                            'administration',
                            'wan setup',
                            'wireless security'
                        ]
                        
                        # Skip if it looks like a router
                        if any(indicator in content for indicator in router_indicators):
                            return None
                        
                        # Look for Tasmota-specific indicators in HTML content
                        tasmota_html_indicators = [
                            'tasmota',
                            'esp8266',
                            'esp32',
                            'cmnd=',
                            'sonoff',
                            'shelly',
                            'toggle</button>',
                            'restart</button>',
                            'information</button>',
                            'main</button>'
                        ]
                        
                        # Check server headers for ESP indicators
                        esp_server_headers = [
                            'esp8266-httpd',
                            'esp32-httpd',
                            'esp8266',
                            'esp32'
                        ]
                        
                        server_header = headers.get('server', '')
                        has_esp_server = any(esp in server_header for esp in esp_server_headers)
                        has_tasmota_content = any(indicator in content for indicator in tasmota_html_indicators)
                        
                        # Only consider it Tasmota if we have strong evidence
                        if has_esp_server or (has_tasmota_content and len([i for i in tasmota_html_indicators if i in content]) >= 2):
                            device_info = self.get_device_info(ip)
                            return device_info
                        
                except requests.exceptions.RequestException:
                    continue
                    
        except Exception as e:
            pass
        
        return None
    
    def get_device_info(self, ip):
        """Get detailed information about a Tasmota device"""
        device_info = {
            'ip': ip,
            'hostname': '',
            'friendly_name': '',
            'device_name': '',
            'version': '',
            'module': '',
            'mac': '',
            'uptime': '',
            'wifi_signal': '',
            'endpoints': [],
            'confirmed_tasmota': False  # Track if we have strong confirmation
        }
        
        try:
            # Try to get status information - this is the most reliable Tasmota identifier
            status_urls = [
                f'http://{ip}/cm?cmnd=Status',
                f'http://{ip}/cm?cmnd=Status%200'
            ]
            
            for url in status_urls:
                try:
                    response = requests.get(url, timeout=self.timeout)
                    if response.status_code == 200:
                        try:
                            data = response.json()
                            # If we successfully get Tasmota status JSON, this is definitely Tasmota
                            if any(key in data for key in ['Status', 'StatusNET', 'StatusSTS']):
                                device_info['confirmed_tasmota'] = True
                                
                            if 'Status' in data:
                                status = data['Status']
                                device_info['module'] = status.get('Module', '')
                                device_info['version'] = status.get('Version', '')
                                device_info['friendly_name'] = status.get('FriendlyName', [''])[0] if isinstance(status.get('FriendlyName'), list) else status.get('FriendlyName', '')
                                device_info['device_name'] = status.get('DeviceName', '')
                            
                            if 'StatusNET' in data:
                                net = data['StatusNET']
                                device_info['hostname'] = net.get('Hostname', '')
                                device_info['mac'] = net.get('Mac', '')
                            
                            if 'StatusSTS' in data:
                                sts = data['StatusSTS']
                                device_info['uptime'] = sts.get('Uptime', '')
                                if 'Wifi' in sts:
                                    device_info['wifi_signal'] = sts['Wifi'].get('Signal', '')
                                    
                        except json.JSONDecodeError:
                            pass
                        break
                except requests.exceptions.RequestException:
                    continue
            
            # Only try additional endpoints if we haven't confirmed it's Tasmota yet
            # or if we need more name information
            if not device_info['friendly_name'] and not device_info['device_name']:
                name_urls = [
                    f'http://{ip}/cm?cmnd=DeviceName',
                    f'http://{ip}/cm?cmnd=FriendlyName',
                    f'http://{ip}/cm?cmnd=Status%201'
                ]
                
                for url in name_urls:
                    try:
                        response = requests.get(url, timeout=self.timeout)
                        if response.status_code == 200:
                            try:
                                data = response.json()
                                if 'DeviceName' in data:
                                    device_info['device_name'] = data['DeviceName']
                                    device_info['confirmed_tasmota'] = True
                                elif 'FriendlyName' in data:
                                    fn = data['FriendlyName']
                                    device_info['friendly_name'] = fn[0] if isinstance(fn, list) else fn
                                    device_info['confirmed_tasmota'] = True
                                elif 'StatusPRM' in data and 'FriendlyName' in data['StatusPRM']:
                                    fn = data['StatusPRM']['FriendlyName']
                                    device_info['friendly_name'] = fn[0] if isinstance(fn, list) else fn
                                    device_info['confirmed_tasmota'] = True
                            except (json.JSONDecodeError, KeyError):
                                pass
                    except requests.exceptions.RequestException:
                        continue
            
            # Check common endpoints - only for confirmed Tasmota devices
            if device_info['confirmed_tasmota']:
                common_endpoints = ['/', '/in', '/cs', '/cn']
                for endpoint in common_endpoints:
                    try:
                        response = requests.get(f'http://{ip}{endpoint}', timeout=1)
                        if response.status_code == 200:
                            device_info['endpoints'].append(endpoint)
                    except:
                        pass
                    
        except Exception as e:
            pass
            
        return device_info
    
    def scan_network(self, network_range=None):
        """Scan network for Tasmota devices using threading"""
        if network_range is None:
            network, local_ip = self.get_local_network()
            if network is None:
                print("Could not determine local network range")
                return []
        else:
            try:
                network = ipaddress.IPv4Network(network_range, strict=False)
            except ValueError as e:
                print(f"Invalid network range: {e}")
                return []
        
        print(f"Scanning network {network} for Tasmota devices...")
        print(f"Using {self.threads} threads with {self.timeout}s timeout")
        
        # Create list of IPs to scan
        ips_to_scan = [str(ip) for ip in network.hosts()]
        
        # Use ThreadPoolExecutor for concurrent scanning
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Submit all scanning tasks
            future_to_ip = {executor.submit(self.check_tasmota_device, ip): ip 
                          for ip in ips_to_scan}
            
            # Process completed tasks
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    result = future.result()
                    if result:
                        self.found_devices.append(result)
                        # Display the device name prominently when found
                        name = ""
                        if result['friendly_name']:
                            name = f" ({result['friendly_name']})"
                        elif result['device_name']:
                            name = f" ({result['device_name']})"
                        elif result['hostname']:
                            name = f" ({result['hostname']})"
                        
                        print(f"Found Tasmota device: {ip}{name}")
                except Exception as e:
                    pass
        
        return self.found_devices

class TasmotaMDNSListener(ServiceListener):
    """mDNS listener for Tasmota devices"""
    def __init__(self):
        self.devices = []
    
    def add_service(self, zeroconf, service_type, name):
        info = zeroconf.get_service_info(service_type, name)
        if info:
            # Check if it's likely a Tasmota device
            if any(keyword in name.lower() for keyword in ['tasmota', 'esp8266', 'esp32']):
                addresses = [socket.inet_ntoa(addr) for addr in info.addresses]
                self.devices.append({
                    'name': name,
                    'addresses': addresses,
                    'port': info.port,
                    'properties': info.properties
                })
                print(f"Found mDNS service: {name} at {addresses}")

def discover_mdns(timeout=10):
    """Discover Tasmota devices using mDNS"""
    print(f"Scanning for mDNS services for {timeout} seconds...")
    
    zeroconf = Zeroconf()
    listener = TasmotaMDNSListener()
    
    # Common service types that Tasmota might advertise
    service_types = [
        "_http._tcp.local.",
        "_tasmota._tcp.local.",
        "_esp8266._tcp.local.",
        "_esp32._tcp.local."
    ]
    
    browsers = []
    for service_type in service_types:
        browser = ServiceBrowser(zeroconf, service_type, listener)
        browsers.append(browser)
    
    try:
        time.sleep(timeout)
    finally:
        zeroconf.close()
    
    return listener.devices

def print_device_info(devices):
    """Print formatted device information"""
    if not devices:
        print("No Tasmota devices found.")
        return
    
    print(f"\n{'='*60}")
    print(f"Found {len(devices)} Tasmota device(s):")
    print(f"{'='*60}")
    
    for i, device in enumerate(devices, 1):
        print(f"\nDevice {i}:")
        print(f"  IP Address: {device['ip']}")
        
        # Display names prominently
        if device['friendly_name']:
            print(f"  Name: {device['friendly_name']}")
        elif device['device_name']:
            print(f"  Device Name: {device['device_name']}")
        
        if device['hostname']:
            print(f"  Hostname: {device['hostname']}")
        if device['version']:
            print(f"  Version: {device['version']}")
        if device['module']:
            print(f"  Module: {device['module']}")
        if device['mac']:
            print(f"  MAC Address: {device['mac']}")
        if device['uptime']:
            print(f"  Uptime: {device['uptime']}")
        if device['wifi_signal']:
            print(f"  WiFi Signal: {device['wifi_signal']} dBm")
        if device['endpoints']:
            print(f"  Available endpoints: {', '.join(device['endpoints'])}")
        print(f"  Web Interface: http://{device['ip']}/")

def main():
    parser = argparse.ArgumentParser(description='Discover Tasmota devices on local network')
    parser.add_argument('--network', '-n', help='Network range to scan (e.g., 192.168.1.0/24)')
    parser.add_argument('--timeout', '-t', type=int, default=3, help='HTTP timeout in seconds (default: 3)')
    parser.add_argument('--threads', type=int, default=50, help='Number of threads to use (default: 50)')
    parser.add_argument('--mdns', '-m', action='store_true', help='Also scan using mDNS discovery')
    parser.add_argument('--mdns-only', action='store_true', help='Only use mDNS discovery')
    
    args = parser.parse_args()
    
    all_devices = []
    
    # mDNS discovery
    if args.mdns or args.mdns_only:
        try:
            mdns_devices = discover_mdns(timeout=10)
            if mdns_devices:
                print(f"Found {len(mdns_devices)} devices via mDNS")
        except ImportError:
            print("mDNS discovery requires 'zeroconf' package: pip install zeroconf")
        except Exception as e:
            print(f"mDNS discovery failed: {e}")
    
    # HTTP scanning
    if not args.mdns_only:
        scanner = TasmotaDiscovery(timeout=args.timeout, threads=args.threads)
        devices = scanner.scan_network(args.network)
        all_devices.extend(devices)
    
    # Print results
    print_device_info(all_devices)
    
    if all_devices:
        print(f"\nScan completed. Found {len(all_devices)} Tasmota device(s).")
    else:
        print("\nScan completed. No Tasmota devices found.")
        print("Try:")
        print("  - Checking if devices are powered on and connected to WiFi")
        print("  - Using --mdns flag for mDNS discovery")
        print("  - Specifying a different network range with --network")

if __name__ == "__main__":
    main()
