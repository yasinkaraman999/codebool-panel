# .NET MVC örnek uygulaması (Katman .NET runtime testi)

`net.acmehost.example` üzerinde canlı test edildi (2026-11-23).

Sunucu derleme yapmaz; yerelde yayınlayıp ZIP'i panelin **Dağıtım** sekmesinden yükleyin:

```bash
cd examples/dotnet-mvc
dotnet publish -c Release -o ../dotnet-mvc-publish -p:UseAppHost=false
cd ../dotnet-mvc-publish && rm -f *.pdb appsettings.Development.json web.config
zip -qr ../kocaeli-mvc.zip .
```

- Hedef çerçeve `net10.0` (sunucu imajı .NET 10, `mcr.microsoft.com/dotnet/aspnet`).
- `UseAppHost=false`: Mac'te üretilen apphost Linux'ta çalışmaz; sunucu `dotnet KocaeliMvc.dll` ile başlatır.
- nginx TLS'i sonlandırır ve konteynerin 8080 portuna HTTP iletir; `UseForwardedHeaders` sayesinde
  uygulama gerçek şemayı (https) ve istemci IP'sini görür. `UseHttpsRedirection` kullanılmaz.
- `/health` sağlık yolu.
