FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS build
RUN apk add --no-cache g++ curl-dev
COPY main.cpp /
RUN g++ -std=c++20 -Os -flto -DNDEBUG -Wall -Wextra -Werror -s main.cpp -lcurl -o /report
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates libstdc++ curl
COPY --from=build /report /report
WORKDIR /app
ENTRYPOINT ["/report"]
