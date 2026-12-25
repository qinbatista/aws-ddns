#include <curl/curl.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

namespace {
volatile std::sig_atomic_t stop = 0;
void shutdown(int) { stop = 1; }
const char* env(const char* k, const char* fallback="") {
    auto v = std::getenv(k);
    return v ? v : fallback;
}
struct Result {
    int code=0;
    long status=0;
    std::string body;
    bool retry_before_send=false;
    bool success() const { return !code && status>=200 && status<300; }
};
size_t collect(char *p,size_t n,size_t m,void *ctx) {
    auto &s=*static_cast<std::string*>(ctx);
    if (n*m>65536-s.size()) return 0;
    s.append(p,n*m);
    return n*m;
}
Result request(const char* url,const char* method) {
    Result r;
    auto c=curl_easy_init();
    if(!c) return {2,0,{}};
    curl_easy_setopt(c,CURLOPT_URL,url);
    curl_easy_setopt(c,CURLOPT_PROTOCOLS_STR,"https");
    curl_easy_setopt(c,CURLOPT_IPRESOLVE,CURL_IPRESOLVE_V4);
    curl_easy_setopt(c,CURLOPT_CONNECTTIMEOUT,8L);
    curl_easy_setopt(c,CURLOPT_TIMEOUT,25L);
    curl_easy_setopt(c,CURLOPT_MAXFILESIZE_LARGE,static_cast<curl_off_t>(65536));
    curl_easy_setopt(c,CURLOPT_FAILONERROR,1L);
    curl_easy_setopt(c,CURLOPT_WRITEFUNCTION,collect);
    curl_easy_setopt(c,CURLOPT_WRITEDATA,&r.body);
    if (*method) curl_easy_setopt(c,CURLOPT_CUSTOMREQUEST,method);
    if (auto ca=std::getenv("CURL_CA_BUNDLE")) curl_easy_setopt(c,CURLOPT_CAINFO,ca);
    else if(auto ca=std::getenv("SSL_CERT_FILE")) curl_easy_setopt(c,CURLOPT_CAINFO,ca);
    if(auto path=std::getenv("SSL_CERT_DIR")) curl_easy_setopt(c,CURLOPT_CAPATH,path);
    std::string agent=std::string("curl/")+curl_version_info(CURLVERSION_NOW)->version;
    curl_easy_setopt(c,CURLOPT_USERAGENT,agent.c_str());
    r.code=curl_easy_perform(c);
    curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&r.status);
    // A late timeout can mean Lambda has already processed the report.
    // Retry only a failed connection for which no transfer started.
    long sent=-1;
    curl_off_t prepared=-1;
    r.retry_before_send = r.status==0 &&
        (r.code==CURLE_COULDNT_RESOLVE_HOST || r.code==CURLE_COULDNT_CONNECT ||
         r.code==CURLE_OPERATION_TIMEDOUT) &&
        curl_easy_getinfo(c,CURLINFO_REQUEST_SIZE,&sent)==CURLE_OK && sent==0 &&
        curl_easy_getinfo(c,CURLINFO_PRETRANSFER_TIME_T,&prepared)==CURLE_OK && prepared==0;
    curl_easy_cleanup(c);
    return r;
}
// Preserve the full curl config grammar without parsing arbitrary directives.
Result config_request(const char* path,const char* verb) {
    std::vector<const char*> args{"curl","--disable","--config",path};
    if (*verb) args.insert(args.end(),{"--request",verb});
    args.insert(args.end(),{"--ipv4","--globoff","--silent","--fail","--proto","=https",
      "--connect-timeout","8","--max-time","25","--max-filesize","65536","--write-out","\n%{http_code}",nullptr});
    int fds[2];
    if (pipe(fds)) return {2,0,{}};
    pid_t child=fork();
    if(!child) {
        close(fds[0]);
        if(dup2(fds[1],STDOUT_FILENO)<0) _exit(126);
        close(fds[1]);
        execv("/usr/bin/curl",const_cast<char* const*>(args.data()));
        _exit(127);
    }
    close(fds[1]);
    if(child<0) {close(fds[0]);return {2,0,{}};}
    std::string body;
    std::array<char,4096> chunk;
    while(true) {
        auto n=read(fds[0],chunk.data(),chunk.size());
        if (n<0 && errno==EINTR) continue;
        if (n<=0) break;
        body.append(chunk.data(),n);
        if(body.size()>65540) break;
    }
    close(fds[0]);
    int status=0;
    while(waitpid(child,&status,0)<0) if(errno!=EINTR) return {2,0,{}};
    auto pos=body.rfind('\n');
    return {WIFEXITED(status)?WEXITSTATUS(status):1,pos==body.npos?0:std::atol(body.c_str()+pos+1),body.substr(0,pos)};
}
void log_result(const Result& r) {
    std::string msg;
    char detail[150];
    if(!r.success()) {
        snprintf(detail,sizeof detail,"WARNING DDNS request failed (HTTP %03ld, curl exit %d)",r.status,r.code);
        msg=detail;
    } else {
        msg="INFO DDNS request succeeded (HTTP "+std::to_string(r.status)+").";
        if(r.body.find("DNS record updated successfully!")!=r.body.npos) msg+=" DNS record updated successfully!";
    }
    timespec now{};
    clock_gettime(CLOCK_REALTIME,&now);
    char ts[32];
    strftime(ts,sizeof ts,"%F %T",localtime(&now.tv_sec));
    snprintf(detail,sizeof detail,"%s,%03ld ",ts,now.tv_nsec/1000000L);
    auto line=std::string(detail)+msg+"\n";
    fputs(line.c_str(),stderr);
    auto file=env("AWS_DDNS_LOG_FILE");
    if(!*file) return;
    struct stat st{};
    if(!stat(file,&st) && st.st_size+line.size()>=128*1024) rename(file,(std::string(file)+".1").c_str());
    if(FILE* out=fopen(file,"a")) {fputs(line.c_str(),out);fclose(out);}
}
}
int main(int argc,char** argv) {
    auto url=env("AWS_LAMBDA"), conf=env("AWS_DDNS_CURL_CONFIG"), verb=env("AWS_DDNS_HTTP_METHOD");
    if(bool(*url)==bool(*conf)) {
        fputs("DDNS configuration error: Set exactly one of AWS_LAMBDA and AWS_DDNS_CURL_CONFIG.\n",stderr);
        return 1;
    }
    char* end=nullptr;
    errno=0;
    auto interval=strtol(env("AWS_DDNS_INTERVAL_SECONDS","3600"),&end,10);
    if(*end || errno==ERANGE || interval<1 || interval>2147483647) {
        fputs("DDNS configuration error: AWS_DDNS_INTERVAL_SECONDS must be positive.\n",stderr);
        return 1;
    }
    bool once=argc==2 && std::string_view(argv[1])=="--once";
    bool align=std::string_view(env("AWS_DDNS_ALIGN_INTERVAL","1"))=="1";
    signal(SIGTERM,shutdown);
    signal(SIGINT,shutdown);
    auto resume=std::atoll(env("YOFA_RESUME_AT","0"));
    while(!stop) {
        auto now=time(nullptr);
        if(!once && resume>now) {sleep(static_cast<unsigned>(std::min<long long>(resume-now,60)));continue;}
        auto result=*conf?config_request(conf,verb):request(url,verb);
        log_result(result);
        if(once) return result.success()?0:1;
        const auto remaining = align ? interval-time(nullptr)%interval : interval;
        if(!stop && !*conf && result.retry_before_send && remaining>36) {
            // One bounded retry inside this slot. Preserve the next aligned tick.
            timespec delay{10,0};
            while(!stop && nanosleep(&delay,&delay)<0 && errno==EINTR) {}
            if(!stop && (!align || interval-time(nullptr)%interval>26))
                log_result(request(url,verb));
        }
        if(stop) break;
        timespec wait{interval,0};
        if(align) {
            timespec t{};
            clock_gettime(CLOCK_REALTIME,&t);
            wait={interval-t.tv_sec%interval-1,999999999L-t.tv_nsec};
        }
        while(!stop && nanosleep(&wait,&wait)<0 && errno==EINTR) {}
    }
}
