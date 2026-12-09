FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/RhinoSec.Snapshot.Api/RhinoSec.Snapshot.Api.csproj src/RhinoSec.Snapshot.Api/
RUN dotnet restore src/RhinoSec.Snapshot.Api
COPY src/ src/
RUN dotnet publish src/RhinoSec.Snapshot.Api -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080 DOTNET_EnableDiagnostics=0
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["dotnet", "RhinoSec.Snapshot.Api.dll"]
