import sys
import os
from datetime import datetime


def parse_line(line):
  parts = line.split()
  ip = parts[0] 
  path = parts[6] 
  status = int(parts[8])
  return ip, path, status

def count_404s(path):
  counts = {}
  with open(path, 'r') as f:
    for line in f:
      ip, url, status = parse_line(line)
      if status == 404:
        if ip in counts:
          counts[ip] += 1
        else:
          counts[ip] = 1
  return counts
        
def flag_ips(counts, threshold):
  flagged = []
  for ip in counts:
    if counts[ip] >= threshold:
      flagged.append(ip)
  return flagged

def find_suspicious(path, patterns):
  matches = []
  with open(path, 'r') as f:
    for line in f:
      ip, url, status = parse_line(line)
      for pattern in patterns:
        if pattern in url:
          matches.append((ip, url))
          break
  return matches
    
def get_user_agent(line):
  quote_parts = line.split('"')
  user_agent = quote_parts[5]
  return user_agent
  
def find_scanners(path, scanners):
  found = []
  with open(path, 'r') as f:
    for line in f:
        ip, url, status = parse_line(line)
        user_agent = get_user_agent(line)
        for scanner in scanners:
          if scanner in user_agent.lower():
            found.append((ip, user_agent))
            break
  return found

def get_time(line):
  parts = line.split()
  timestamp = parts[3]
  t = datetime.strptime(timestamp[1:], "%d/%b/%Y:%H:%M:%S")
  return t

def find_404_bursts(path, limit, window):
  flagged_ips = []
  ip_404_count = {}
  with open(path, 'r') as f:
    for line in f:
      timestamp = get_time(line)
      ip, url, status = parse_line(line)
      if status == 404:
        if ip in ip_404_count:
          ip_404_count[ip].append(timestamp)
        else:
          ip_404_count[ip] = [timestamp]

    for ip in ip_404_count:
      times_404 = ip_404_count[ip]
      for i in range(len(times_404) - limit + 1):
        first = times_404[i]
        last = times_404[i + limit - 1]
        if (last - first).total_seconds() <= window:
            flagged_ips.append(ip)
            break

  return flagged_ips
          
        
    
  
      
if __name__ == "__main__":

  patterns = ['/.env', '/wp-admin', '../']
  scanners = ['sqlmap', 'nikto']
  if len(sys.argv) < 5:
    print('Usage: python3 analyzer.py <log file> <threshold> <burst limit> <window>')
  
  elif not sys.argv[2].isdigit():
    print("The threshold must be a number")

  elif not sys.argv[3].isdigit():
    print("The burst limit must be a number")

  elif not sys.argv[4].isdigit():
    print("The window must be a number")

  elif not os.path.isfile(sys.argv[1]):
      print("The file doesn't exist")
    
          
  
  else:
    path = sys.argv[1]
    threshold = int(sys.argv[2])
    burst_limit = int(sys.argv[3])
    window_arg = int(sys.argv[4])
    counted_404s = count_404s(path)
    flagged = flag_ips(counted_404s, threshold)
    suspicious = find_suspicious(path, patterns)
    found = find_scanners(path, scanners)
    bursts = find_404_bursts(path, burst_limit, window_arg)
    
    print('404 FLOODS (', sys.argv[2], '+):')
    for flag in flagged:
      print(flag)
      
    print('SUSPICIOUS PATHS:') 
    for ip, url in suspicious:
      print(ip, url)

    print('SCANNERS:')
    for ip, user_agent in found:
      print(ip, user_agent)

    print('404 BURSTS:')
    for burst in bursts:
      print(burst)


    

  


      
    
  
