# Runtime-only Dockerfile
# For the VM, run deployment/build/build.sh --clean --runtime linux-x64.
# Build from the repo root with: docker build --platform linux/amd64 -f deployment/Dockerfile -t onebighead .

FROM mcr.microsoft.com/dotnet/aspnet:10.0
# The Linux SkiaSharp asset links to fontconfig in the runtime image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libfontconfig1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY publish/ .
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080
ENTRYPOINT ["dotnet", "backend.dll"]
