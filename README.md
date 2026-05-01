# Docksec
This is just a basic tool written in Go to detect the security concerns of docker contiainer after scanning the running containers it just prints the output as well as redirect the ouptput to the `json` file
# Installation
First of all this project was done on Ubuntu (Debian Distribution). You can clone this repo on any distro that has `go`. You can install go on debian using the following command
```bash
sudo apt update
sudo apt-get install golang
```
But if you want to install the latest version you can just refer to GO's official web page and follow the instructions
# Compilation
You can run the project using by navigating into the `docksec` directory and by runnning the following command
```bash
cd docksec/
go run main.go
```
You can also built the binary
```bash
go build -o docksec main.go
```
