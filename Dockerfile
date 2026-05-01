# This is the docker file for ubuntu to test whether it si detecing vulnerabilties or not
FROM ubuntu:latest
WORKDIR /app
RUN apt-get update && apt-get install -y \
    net-tools
CMD ["/bin/bash"]
