local fs=require('nixio.fs')
local json=require('luci.jsonc')
local P='/etc/cudy-routing/'
local pc=assert(json.parse(fs.readfile(P..'pc.json') or ''),'Missing PC settings')
local a,b,c,d=tostring(pc.ip or ''):match('^(%d+)%.(%d+)%.(%d+)%.(%d+)$')
assert(a=='192' and b=='168' and c=='10' and tonumber(d or 0)>1 and tonumber(d)<255,'Invalid PC address')
if arg[1]=='ip' then io.write(pc.ip); return end
assert(arg[1]=='render','Unknown operation')
local mode=arg[4] or (fs.readfile(P..'pc-mode') or 'rules'):match('^%s*(%a+)')
assert(mode=='full' or mode=='rules' or mode=='bypass','Invalid PC mode')
local config=assert(json.parse(fs.readfile(arg[2]) or ''),'Invalid base config')
assert(type(config.rules)=='table','Missing rules')
local found=false
for _,proxy in ipairs(config.proxies or {}) do if proxy.name=='LAB_VLESS' then found=true end end
assert(found,'Missing VPN node')
-- Keep the local YouTube TCP listener across subscription and PC-mode reloads.
-- youtube-mode.sh restricts it to LAN connections redirected by our firewall.
assert(config['bind-address']=='192.168.10.1','Unexpected proxy bind address')
assert(not config['redir-port'] or config['redir-port']==0 or config['redir-port']==17892,'Redirect port already in use')
config['redir-port']=17892

-- Route known application DoH through the selected tunnel. Keep blocking
-- rules first and preserve the generated DIRECT fallback for unknown traffic.
local doh_rules={}
for _,name in ipairs({'dns.google','cloudflare-dns.com','dns.quad9.net',
 'dns10.quad9.net','dns11.quad9.net','dns12.quad9.net','dns.nextdns.io',
 'dns.adguard-dns.com','family.adguard-dns.com','unfiltered.adguard-dns.com',
 'doh.opendns.com','doh.umbrella.com','common.dot.dns.yandex.net'}) do
 table.insert(doh_rules,'DOMAIN-SUFFIX,'..name..',LAB_VLESS')
end
for _,address in ipairs({'8.8.8.8','8.8.4.4','1.1.1.1','1.0.0.1',
 '1.1.1.2','1.0.0.2','1.1.1.3','1.0.0.3','9.9.9.9','149.112.112.112',
 '9.9.9.10','149.112.112.10','9.9.9.11','149.112.112.11',
 '9.9.9.12','149.112.112.12','94.140.14.14','94.140.15.15',
 '208.67.222.222','208.67.220.220','77.88.8.8','77.88.8.1'}) do
 table.insert(doh_rules,'AND,((DST-PORT,443),(IP-CIDR,'..address..'/32,no-resolve)),LAB_VLESS')
end
local first=1
while config.rules[first] and
 (config.rules[first]:match(',REJECT$') or config.rules[first]:match(',REJECT,no%-resolve$')) do
 first=first+1
end
for index,rule in ipairs(doh_rules) do table.insert(config.rules,first+index-1,rule) end

if mode=='full' then table.insert(config.rules,1,'SRC-IP-CIDR,'..pc.ip..'/32,LAB_VLESS') end
if mode=='bypass' then table.insert(config.rules,1,'SRC-IP-CIDR,'..pc.ip..'/32,DIRECT') end
if fs.access(P..'subscription-config.lua') then
 local subscriptions=assert(loadfile(P..'subscription-config.lua'))()
 subscriptions(config, P..'subscriptions/')
end

-- A LAN client's Vision connection must reach the VPN listener even when its
-- TLS name matches an ad-block rule. Match the listener, never the TLS name.
local transports=json.parse(fs.readfile(P..'transport-nodes.json') or '{}') or {}
local vision_ip,vision_port=tostring(transports.vless or ''):match('^vless://[^@]+@([%d.]+):(%d+)')
if not vision_ip then
 for _,proxy in ipairs(config.proxies or {}) do
  if proxy.name=='CUDY_2BAIKAL' and proxy.type=='vless' and (not proxy.network or proxy.network=='tcp') then
   vision_ip,vision_port=proxy.server,proxy.port
   break
  end
 end
end
local p1,p2,p3,p4=tostring(vision_ip or ''):match('^(%d+)%.(%d+)%.(%d+)%.(%d+)$')
vision_port=tonumber(vision_port)
if p1 and tonumber(p1)<256 and tonumber(p2)<256 and tonumber(p3)<256 and tonumber(p4)<256
 and vision_port and vision_port>=1 and vision_port<=65535 and vision_port%1==0 then
 table.insert(config.rules,1,string.format('AND,((NETWORK,tcp),(DST-PORT,%d),(IP-CIDR,%s/32,no-resolve)),DIRECT',
  vision_port,vision_ip))
end

local dns=config.dns
if dns then
 local cloudflare='https://cloudflare-dns.com/dns-query#LAB_VLESS'
 for domain,servers in pairs(dns['nameserver-policy'] or {}) do
  if type(servers)=='table' and #servers==1 and servers[1]==cloudflare then
   dns['nameserver-policy'][domain]={cloudflare, 'tls://9.9.9.9#LAB_VLESS'}
  end
 end
 local yandex='https://common.dot.dns.yandex.net/dns-query#DIRECT'
 if type(dns.nameserver)=='table' and #dns.nameserver==1 and dns.nameserver[1]==yandex then
  dns.nameserver={yandex, 'tls://1.1.1.1#DIRECT'}
 end
 dns['default-nameserver']={'https://1.1.1.1/dns-query', 'tls://8.8.8.8'}
end

-- LuCI escapes slashes as \/; this Mihomo build's YAML reader rejects that JSON escape.
local encoded=json.stringify(config):gsub('\\/','/')
assert(fs.writefile(arg[3]..'.new',encoded),'Cannot write runtime config')
assert(fs.rename(arg[3]..'.new',arg[3]),'Cannot commit runtime config')
