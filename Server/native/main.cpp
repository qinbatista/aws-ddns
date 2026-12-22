#include <arpa/inet.h>
#include <netdb.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <curl/curl.h>
#include <json-c/json.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>

namespace {
using std::string;
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
struct Client {
    std::array<unsigned char,32> key{};
    long last_stamp=0;
    string previous;
    double logged=0;
};
using Registry=std::map<string,Client>;
string env(const char* k, const char* fallback="") {
    const char* s=getenv(k);
    return s?s:fallback;
}
string trim(string s) {
    const char* ws=" \t\r\n\f\v";
    s.erase(0,s.find_first_not_of(ws));
    s.erase(s.find_last_not_of(ws)+1);
    return s;
}
string domain(string s) {
    s=trim(s);
    while(!s.empty() && s.back()=='.') s.pop_back();
    for(char &c:s) c=std::tolower(static_cast<unsigned char>(c));
    return s;
}
void load(Registry &clients,const string &name,const string &path) {
    Client item;
    if(name.empty() || clients.contains(name)) throw std::runtime_error("Invalid report domain");
    FILE* f=fopen(path.c_str(),"rb");
    if (!f) throw std::runtime_error("Missing report key");
    bool ok=fread(item.key.data(),1,32,f)==32 && fgetc(f)==EOF && !ferror(f);
    fclose(f);
    if(!ok) throw std::runtime_error("Invalid report key");
    for(const auto &[k,v]:clients) if(!CRYPTO_memcmp(v.key.data(),item.key.data(),32))
        throw std::runtime_error("Duplicate key");
    clients.emplace(name,item);
}
Registry clients() {
    Registry out;
    auto path=env("UDP_REPORT_KEY_FILE");
    if(!path.empty()) load(out,domain(env("UDP_REPORT_DOMAIN")),path);
    auto map=env("UDP_REPORT_CLIENT_KEYS_FILE");
    if(!map.empty()) {
        Json obj(json_object_from_file(map.c_str()),json_object_put);
        if(!json_object_is_type(obj.get(),json_type_object)||!json_object_object_length(obj.get()))
            throw std::runtime_error("Invalid client map");
        json_object_object_foreach(obj.get(),key,value) {
            if(!json_object_is_type(value,json_type_string)) throw std::runtime_error("Invalid client path");
            load(out,domain(key),json_object_get_string(value));
        }
    }
    if(out.empty()) throw std::runtime_error("Signed receiver requires configured keys");
    return out;
}
void log(const string &msg) {
    auto t=time(nullptr);
    char ts[32];
    strftime(ts,sizeof ts,"[%F %T] ",localtime(&t));
    auto line=string(ts)+msg+"\n";
    fputs(line.c_str(),stdout);fflush(stdout);
    static const string path=env("UDP_SERVER_LOG_FILE","/app/udp_server.log");
    if(path=="-") return;
    if(FILE* f=fopen(path.c_str(),"a")) {
        fputs(line.c_str(),f);fclose(f);
        struct stat st{};
        if(!stat(path.c_str(),&st) && st.st_size>20*1024*1024) remove(path.c_str());
    }
}
string lookup(const string &host) {
    if(host.empty()) return {};
    addrinfo opt{},*res=nullptr;
    opt.ai_family=AF_INET;
    if(getaddrinfo(host.c_str(),nullptr,&opt,&res)) return {};
    char addr[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET,&reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr,addr,sizeof addr);
    freeaddrinfo(res);
    return addr;
}
// Match the receiver's existing Python 3.10 IPv4Address.is_global ranges.
bool global_ip(const string &ip) {
    in_addr parsed{};
    if(inet_pton(AF_INET,ip.c_str(),&parsed)!=1) return false;
    unsigned x=ntohl(parsed.s_addr);
    static constexpr std::pair<unsigned,unsigned> exclusions[]={
        {0,8},{0x0a000000,8},{0x64400000,10},{0x7f000000,8},{0xa9fe0000,16},
        {0xac100000,12},{0xc0000000,29},{0xc00000aa,31},{0xc0000200,24},
        {0xc0a80000,16},{0xc6120000,15},{0xc6336400,24},{0xcb007100,24},{0xf0000000,4}};
    for(auto [start,bits]:exclusions) if(((x^start)>>(32-bits))==0) return false;
    return true;
}
double seconds() {
    timeval tv{};gettimeofday(&tv,nullptr);
    return tv.tv_sec+tv.tv_usec/1000000.;
}
bool verify(const string& data,Client& c,const string& stamp,size_t pos) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned len=0;
    if(!HMAC(EVP_sha256(),c.key.data(),32,reinterpret_cast<const unsigned char*>(data.data()),pos,digest,&len)||len!=32) return false;
    char expected[64];
    const char* hex="0123456789abcdef";
    for(int i=0;i<32;i++) {
        expected[2*i]=hex[digest[i]>>4];expected[2*i+1]=hex[digest[i]&15];
    }
    if(CRYPTO_memcmp(expected,data.data()+pos+1,64)) return false;
    long t;
    auto end=stamp.data()+stamp.size();
    auto result=std::from_chars(stamp.data(),end,t);
    if(result.ec!=std::errc{}||result.ptr!=end||t<=c.last_stamp||std::abs(seconds()-t)>180) return false;
    c.last_stamp=t;
    return true;
}
size_t receive(char* b,size_t n,size_t m,void* ctx) {
    auto &s=*static_cast<string*>(ctx);
    if(n*m>1048576-s.size()) return 0;
    s.append(b,n*m);
    return n*m;
}
bool update(const string &url,const string &host,const string &ip,const string &conn) {
    Json obj(json_object_new_object(),json_object_put);
    json_object_object_add(obj.get(),"client_ip",json_object_new_string(ip.c_str()));
    json_object_object_add(obj.get(),"connectivity",json_object_new_string(conn.c_str()));
    json_object_object_add(obj.get(),"domain_name",json_object_new_string(host.c_str()));
    string output;
    // Single-threaded receiver, one authorized origin. Reuse TLS sessions and DNS.
    static std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> session(curl_easy_init(), curl_easy_cleanup);
    auto curl=session.get();
    if(!curl) return false;
    curl_easy_reset(curl);
    auto headers=curl_slist_append(nullptr,"Content-Type: application/json");
    curl_easy_setopt(curl,CURLOPT_URL,url.c_str());
    curl_easy_setopt(curl,CURLOPT_PROTOCOLS_STR,"https");
    curl_easy_setopt(curl,CURLOPT_TIMEOUT,10L);
    curl_easy_setopt(curl,CURLOPT_HTTPHEADER,headers);
    curl_easy_setopt(curl,CURLOPT_POSTFIELDS,json_object_to_json_string_ext(obj.get(),JSON_C_TO_STRING_PLAIN));
    curl_easy_setopt(curl,CURLOPT_WRITEFUNCTION,receive);
    curl_easy_setopt(curl,CURLOPT_WRITEDATA,&output);
    if(auto ca=getenv("REQUESTS_CA_BUNDLE")) curl_easy_setopt(curl,CURLOPT_CAINFO,ca);
    auto err=curl_easy_perform(curl);
    long code=0;
    curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&code);
    curl_easy_reset(curl);curl_slist_free_all(headers);
    if(err || code>=400) {log("Lambda update failed: status="+std::to_string(code));return false;}
    Json result(json_tokener_parse(output.c_str()),json_object_put);
    auto message=json_object_object_get(result.get(),"message");
    return json_object_is_type(message,json_type_string) && string(json_object_get_string(message))=="DNS record updated successfully!";
}
struct Receiver {
    Registry registry=clients();
    string url=env("IPV4_DOMAIN_UPDATE_LAMBDA");
    string server=trim(env("SERVER_DOMAIN_NAME"));
    string addr=lookup(server);
    long throttle=std::max(1L,std::stol(env("RECEIVE_LOG_INTERVAL_SECONDS","5")));
    void handle(const string &data) {
        if(data.size()<65 || data.find('\0')!=string::npos) return;
        auto pos=data.size()-65;
        if(data[pos]!=',') return;
        std::array<string,5> f;
        size_t cursor=0;
        for(auto &part:f) {
            auto end=data.find(',',cursor);
            if(end==string::npos) return;
            part=data.substr(cursor,end-cursor);
            cursor=end+1;
        }
        if(cursor!=pos+1 || f[1]!="v4" || (f[3]!="0"&&f[3]!="1")) return;
        auto it=registry.find(f[0]);
        auto ip=trim(f[2]);
        if(it==registry.end() || !global_ip(ip) || !verify(data,it->second,f[4],pos)) return;
        auto &c=it->second;
        string dns=lookup(f[0]);
        string action=dns==ip ? "not_updated:dns_already_matches" :
            update(url,f[0],ip,f[3]) ? "updated:dns_not_match_update_sent" : "not_updated:lambda_call_failed";
        auto msg="[client="+ip+"] [domain="+f[0]+"@"+(dns.empty()?"-":dns)+"] -> [server="+
            (server.empty()?"-":server)+"@"+(addr.empty()?"-":addr)+"] [action="+action+"]||";
        double now=seconds();
        if(msg!=c.previous||now-c.logged>=throttle) {log(msg);c.previous=msg;c.logged=now;}
    }
};
volatile sig_atomic_t stop=0;
void shutdown(int) {stop=1;}
}
int main() try {
    Receiver receiver;
    if(!receiver.url.starts_with("https://")) throw std::runtime_error("Missing HTTPS update target");
    sockaddr_in local{};
    local.sin_family=AF_INET;local.sin_port=htons(7010);
    auto host=env("UDP_LISTEN_HOST");
    if(!host.empty()&&inet_pton(AF_INET,host.c_str(),&local.sin_addr)!=1) throw std::runtime_error("Invalid bind host");
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd<0||bind(fd,reinterpret_cast<sockaddr*>(&local),sizeof local)) throw std::runtime_error("Receiver bind failed");
    struct sigaction sa{};sa.sa_handler=shutdown;
    sigaction(SIGTERM,&sa,nullptr);sigaction(SIGINT,&sa,nullptr);
    log("UDP server started on port 7010.");
    while(!stop) {
        char data[1024];
        auto n=recv(fd,data,sizeof data,0);
        if(n<0) {if(errno==EINTR) continue;return 1;}
        receiver.handle(string(data,n));
    }
    close(fd);
} catch (const std::exception &e) {fprintf(stderr,"%s\n",e.what());return 1;}
