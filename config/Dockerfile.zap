FROM eclipse-temurin:21-jre-jammy@sha256:1eac8b8fee11ca7d6725a48bc5d41992ed1561504ebae25490d2d062847e8269 AS base
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

FROM base AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends unzip jq \
    && rm -rf /var/lib/apt/lists/*
COPY config/engine-lock.json /tmp/engine-lock.json
RUN set -eu; \
    lock=/tmp/engine-lock.json; \
    curl --fail --silent --show-error --location "$(jq -r '.core.url' "$lock")" -o /tmp/zap.zip; \
    echo "$(jq -r '.core.sha256' "$lock")  /tmp/zap.zip" | sha256sum -c -; \
    unzip -q /tmp/zap.zip -d /opt; \
    mv "/opt/ZAP_$(jq -r '.core.version' "$lock")" /opt/zap; \
    mkdir /tmp/selected; \
    for id in $(jq -r '.addons | keys[]' "$lock"); do \
        file="$(jq -r --arg id "$id" '.addons[$id].file' "$lock")"; \
        url="$(jq -r --arg id "$id" '.addons[$id].url // empty' "$lock")"; \
        if [ -n "$url" ]; then \
            curl --fail --silent --show-error --location "$url" -o "/tmp/selected/$file"; \
        else \
            cp "/opt/zap/plugin/$file" "/tmp/selected/$file"; \
        fi; \
        echo "$(jq -r --arg id "$id" '.addons[$id].sha256' "$lock")  /tmp/selected/$file" | sha256sum -c -; \
    done; \
    rm -r /opt/zap/plugin; \
    mv /tmp/selected /opt/zap/plugin

FROM base
COPY --from=fetch /opt/zap /opt/zap
USER 10001:10001
WORKDIR /opt/zap
ENTRYPOINT ["java", "-XX:ActiveProcessorCount=2", "-Xmx768m", "-Duser.home=/tmp", "-jar", "/opt/zap/zap-2.17.0.jar"]
