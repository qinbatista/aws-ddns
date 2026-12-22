FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS build
RUN apk add --no-cache g++ curl-dev json-c-dev openssl-dev tzdata
COPY main.cpp /
RUN g++ -std=c++20 -Os -flto -DNDEBUG -Wall -Wextra -Werror -s main.cpp -lcurl -lcrypto -ljson-c -o /receiver
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates libstdc++ libcurl libcrypto3 json-c
COPY --from=build /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
COPY --from=build /receiver /receiver
WORKDIR /app
EXPOSE 7010/udp
ENTRYPOINT ["/receiver"]
