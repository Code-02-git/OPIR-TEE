FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    libssl-dev \
    libboost-dev \
    libgtest-dev \
    ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/opir-tee
COPY . /workspace/opir-tee

RUN cmake -B build-linux -G Ninja -DCMAKE_BUILD_TYPE=Release \
 && cmake --build build-linux -j"$(nproc)" \
 && ctest --test-dir build-linux --output-on-failure

CMD ["./build-linux/opir_bench", "--sizes", "20,24", "--repeats", "10"]
