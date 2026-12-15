# Runtime-only Dockerfile
# For the VM, run deployment/build/build.sh --clean --runtime linux-x64.
# Build from the repo root with: docker build --platform linux/amd64 -f deployment/Dockerfile -t onebighead .

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY publish/ .
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080
ENTRYPOINT ["dotnet", "backend.dll"]
