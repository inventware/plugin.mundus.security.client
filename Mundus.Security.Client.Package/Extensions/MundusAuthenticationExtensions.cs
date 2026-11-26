using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Mundus.Security.Client.Configuration;
using Mundus.Security.Client.DTOs;
using Mundus.Security.Client.Services;
using System.ComponentModel;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;


namespace Mundus.Security.Client.Extensions
{
    [Description("This is a static class that will contain the `AddMundusAuthentication()` extension method. It is " +
        "designed to intercept the .NET pipeline, manage a dynamic cache based on contract duration, and populate " +
        "'HttpContext.User' with the authenticated user's 'ClaimsPrincipal'.")]
    public static class MundusAuthenticationExtensions
    {
        private static MundusConfigurationOptions? _mundusConfigurationOptions;
        private static readonly SemaphoreSlim _handshakeLock = new(1, 1);

        public static IServiceCollection AddMundusAuthentication(this IServiceCollection services)
        {
            _mundusConfigurationOptions = new MundusConfigurationOptions();
            services.AddSingleton(_mundusConfigurationOptions);

            // 🎯 Inject restricted CORS using the very URL declared in the client's environment:
            services.AddCors(corsOptions =>
            {
                corsOptions.AddPolicy("MundusSatelliteCorsPolicy", policy =>
                {
                    policy.WithOrigins(_mundusConfigurationOptions.FrontSatelliteUrl)
                          .AllowAnyHeader()
                          .AllowAnyMethod()
                          .AllowCredentials(); // Strict origin
                });
            });

            EnsureOptionsRegistered(services);

            var sp = services.BuildServiceProvider();
            var httpContextAccessor = sp.GetRequiredService<IHttpContextAccessor>();

            services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
                .AddJwtBearer(jwtOptions => ConfigureJwtBearerOptions(jwtOptions, httpContextAccessor));

            return services;
        }


        private static void EnsureOptionsRegistered(IServiceCollection services)
        {
            static void ConfigureResilience(Microsoft.Extensions.Http.Resilience.HttpStandardResilienceOptions options)
            {
                if (options.TotalRequestTimeout != null)
                    options.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(45);

                if (options.Retry != null)
                {
                    options.Retry.MaxRetryAttempts = 3;
                    options.Retry.UseJitter = true;
                    options.Retry.Delay = TimeSpan.FromSeconds(2);
                }

                if (options.AttemptTimeout != null)
                    options.AttemptTimeout.Timeout = TimeSpan.FromSeconds(20);

                if (options.CircuitBreaker != null)
                {
                    options.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(40);
                    options.CircuitBreaker.FailureRatio = 0.5;
                }
            }

            services.AddHttpClient<MundusHttpClient>()
                .AddStandardResilienceHandler(ConfigureResilience);

            services.AddHttpClient("MundusHandshakeClient")
                .AddStandardResilienceHandler(ConfigureResilience);

            services.AddMemoryCache();

            services.AddHttpContextAccessor();
        }


        private static void ConfigureJwtBearerOptions(JwtBearerOptions jwtOptions, IHttpContextAccessor 
            httpContextAccessor)
        {
            jwtOptions.RequireHttpsMetadata = true;
            jwtOptions.Events = new JwtBearerEvents {
                OnMessageReceived = context => HandleIncomingMessageAsync(context)
            };

            jwtOptions.TokenValidationParameters = ConfigureTokenValidationParameters(httpContextAccessor);
        }


        /// <summary>
        /// [🛡️] It serves a single purpose: ensuring that satellite api can decrypt and mathematically validate—within 
        /// local RAM. Whether the token from an incoming user is authentic. Without this event, satellite app wouldn't 
        /// know the `JwtSecretKey` for that company's contract needed to verify the signature of an user.
        /// </summary>
        /// <returns></returns>
        private static async Task HandleIncomingMessageAsync(MessageReceivedContext context)
        {
            // 🌟 If the active request is for anonymous public routes — WITHOUT a JWT token — the request body stream
            // cannot be readed, ensuring that the JSON arrives at Mundus Security 100% intact and fully populated.
            if (context.Request.Headers == null || 
                !context.Request.Headers.TryGetValue("Authorization", out var authValues))
            {
                return;
            }

            if (context.Request.Path.Value!.EndsWith("/login", StringComparison.OrdinalIgnoreCase)){
                return;
            }

            var loggerFactory = context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>();
            var logger = loggerFactory.CreateLogger("MundusSecurity");

            try
            {
                // Extract token:
                var auth = context.Request.Headers["Authorization"].FirstOrDefault();
                if (string.IsNullOrWhiteSpace(auth) || !auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)){
                    return;
                }

                var token = auth.Substring("Bearer ".Length).Trim();
                context.Token = token;

                JwtSecurityToken jwt = await MathValidateAndDeserialiseJwtSecurityToken(token);
                if (jwt == null)
                    return;

                // 🎯 Comparing the 'exp' claim against the current server UTC clock. If the token has expired, the
                // request is aborted IMMEDIATELY in local RAM, saving network calls and potential database round-trips!
                if (jwt.ValidTo < DateTime.UtcNow)
                {
                    context.Fail("The sended token has expired. Access denied due to timeout.");
                    return;
                }

                var companyCode = jwt.Claims.FirstOrDefault(c => c.Type == "AuthorizedCompanyCode")?.Value;
                if (string.IsNullOrWhiteSpace(companyCode)) 
                    return;

                var applicationCode = jwt.Claims.FirstOrDefault(c => c.Type == "ApplicationCode")?.Value;
                if (string.IsNullOrWhiteSpace(applicationCode))
                    return;

                var configuration = await FetchAndCacheConfigurationAsync(context, companyCode, applicationCode)
                    .ConfigureAwait(false);

                if (configuration != null){
                    PopulateHttpContextItems(context, configuration);
                }
            }
            catch (Exception ex)
            {
                LogSecurityError(context, ex);
                return;
            }
        }


        private static async Task<JwtSecurityToken> MathValidateAndDeserialiseJwtSecurityToken(string token)
        {
            if (string.IsNullOrEmpty(token))
                return null;

            JwtSecurityToken jwt;
            try
            {
                var handler = new JwtSecurityTokenHandler();
                jwt = handler.ReadJwtToken(token);
            }
            catch
            {
                return null;
            }
            return jwt;
        }


        private static async Task<MundusTokenConfigurationResponseDTO?> FetchAndCacheConfigurationAsync(
            MessageReceivedContext context, string companyCode, string applicationCode)
        {
            var cache = context.HttpContext.RequestServices.GetService<IMemoryCache>();
            if (cache == null)
                return null;

            var cacheKey = $"MUNDUS_CFG_{companyCode.ToUpper()}_{applicationCode.ToUpper()}";
            if (cache.TryGetValue(cacheKey, out MundusTokenConfigurationResponseDTO? cachedConfiguration))
                return cachedConfiguration;

            // 🎯 Native IHttpClientFactory is used to make an isolated infrastructure call, without going through
            // the business rules and token inheritance of MundusHttpClient:
            var httpClientFactory = context.HttpContext.RequestServices.GetRequiredService<IHttpClientFactory>();
            var options = context.HttpContext.RequestServices.GetService<MundusConfigurationOptions>();
            if (options == null)
                return null;

            await _handshakeLock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (cache.TryGetValue(cacheKey, out cachedConfiguration))
                    return cachedConfiguration;

                using var httpClient = httpClientFactory.CreateClient("MundusHandshakeClient");
                var baseUrl = options.ApiMundusSecurityUrl.TrimEnd('/');

                // 1. First step of the handshake: Acquire a clean Machine-to-Machine (M2M) token
                var machineToken = await AcquireMachineTokenAsync(httpClient, baseUrl, options)
                    .ConfigureAwait(false);

                if (string.IsNullOrWhiteSpace(machineToken))
                    return null;

                // 2. Second step of the handshake: Fetch contract settings using the isolated M2M token
                var handshakeResult = await RetrieveHandshakeSettingsAsync(httpClient, baseUrl, options, machineToken)
                    .ConfigureAwait(false);

                if (handshakeResult is not { configuration: not null } result)
                    return null;

                cache.Set(cacheKey, result.configuration, result.entryOptions);

                return result.configuration;
            }
            catch
            {
                return null;
            }
            finally
            {
                _handshakeLock.Release();
            }
        }


        private static async Task<string?> AcquireMachineTokenAsync(HttpClient httpClient, string baseUrl, 
            MundusConfigurationOptions options)
        {
            var m2mTokenUrl = $"{baseUrl}/api/v1/administration/m2m/connect/token";

            var credentialsPayload = new
            {
                applicationCode = options.ApplicationCode,
                companyCode = options.CompanyCode,
                grantType = "client_credentials",
                clientId = options.ClientId,
                clientSecret = options.ClientSecret
            };

            using var response = await httpClient
                .PostAsJsonAsync(m2mTokenUrl, credentialsPayload)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
                return null;

            var json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);

            if (doc.RootElement.TryGetProperty("token", out var tokenProp) ||
                doc.RootElement.TryGetProperty("access_token", out tokenProp))
            {
                return tokenProp.GetString();
            }

            return null;
        }


        private static async Task<(
            MundusTokenConfigurationResponseDTO? configuration, 
            MemoryCacheEntryOptions entryOptions)?>
        RetrieveHandshakeSettingsAsync(HttpClient httpClient, string baseUrl, MundusConfigurationOptions options, 
            string machineToken)
        {
            var handshakeUrl = $"{baseUrl}/api/v1/administration/handshake-settings";

            using var request = new HttpRequestMessage(HttpMethod.Get, handshakeUrl);
            request.Headers.Add("X-Application-Code", options.ApplicationCode);
            request.Headers.Add("X-Origin-Url", options.ApiMundusSecurityUrl ?? baseUrl);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", machineToken);

            using var response = await httpClient.SendAsync(request).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            return await DeserialiseHttpResponseBody(response).ConfigureAwait(false);
        }



        private static async Task<(MundusTokenConfigurationResponseDTO?, MemoryCacheEntryOptions)>
            DeserialiseHttpResponseBody(HttpResponseMessage response)
        {
            var tokenJson = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            using var doc = JsonDocument.Parse(tokenJson);
            var jsonElement = doc.RootElement.GetProperty("dto");

            string rawIssuerAndAudiences = jsonElement.GetProperty("jwtIssuer").GetString() 
                ?? string.Empty;

            string[] urlsArray = rawIssuerAndAudiences
                .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(url => url.Trim())
                .ToArray();

            string mainIssuer = urlsArray.FirstOrDefault() 
                ?? rawIssuerAndAudiences;

            var configuration = new MundusTokenConfigurationResponseDTO
            {
                JwtSecretKey = jsonElement.GetProperty("jwtSecretKey").GetString(),
                JwtIssuer = mainIssuer,     // .NET requires a unique string Issuer for ValidIssuer
                Urls = urlsArray,           // Feeding the property with the real array dismembered!
                TokenExpirationMinutes = jsonElement.TryGetProperty("tokenExpirationMinutes", out var expProp) 
                    ? expProp.GetInt32() 
                    : 30
            };

            var entryOptions = new MemoryCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(Math.Max(1,
                    configuration.TokenExpirationMinutes))
            };

            return (configuration, entryOptions);
        }


        private static void PopulateHttpContextItems(MessageReceivedContext context, 
            MundusTokenConfigurationResponseDTO configuration)
        {
            var keyBytes = Encoding.UTF8.GetBytes(configuration.JwtSecretKey ?? string.Empty);
            var symmetricKey = new SymmetricSecurityKey(keyBytes);
            context.HttpContext.Items["Mundus_SecurityKey"] = symmetricKey;
            context.HttpContext.Items["Mundus_Issuer"] = configuration.JwtIssuer;
            context.HttpContext.Items["Mundus_Audiences"] = configuration.Urls ?? Array.Empty<string>();
        }


        private static void LogSecurityError(MessageReceivedContext context, Exception exception)
        {
            try
            {
                var loggerFactory = context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>();
                var logger = loggerFactory.CreateLogger("MundusSecurity");
                logger.LogError(exception, "[MUNDUS_SECURITY_ERROR] {Message}", exception.Message);
            }
            catch
            {
                // Swallow logging errors to avoid masking original exception.
            }

            try
            {
                context.Fail(exception);
            }
            catch
            {
                // Ignore!!!
            }
        }


        private static TokenValidationParameters ConfigureTokenValidationParameters(IHttpContextAccessor
            httpContextAccessor)
        {
            return new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateIssuerSigningKey = true,
                ValidateLifetime = true,

                IssuerSigningKeyResolver = (token, securityToken, kid, parameters) =>
                {
                    var http = httpContextAccessor.HttpContext;
                    var key = http?.Items["Mundus_SecurityKey"] as SymmetricSecurityKey;
                    if (key == null)
                        return Enumerable.Empty<SecurityKey>();
                    return new[] { key };
                },

                AudienceValidator = (audiences, securityToken, validationParameters) =>
                {
                    var http = httpContextAccessor.HttpContext;
                    var expected = http?.Items["Mundus_Audiences"] as string[];
                    if (expected == null || expected.Length == 0)
                        return false;
                    return audiences.Any(a => expected.Contains(a, StringComparer.OrdinalIgnoreCase));
                },

                IssuerValidator = (issuer, securityToken, validationParameters) =>
                {
                    var http = httpContextAccessor.HttpContext;
                    return http?.Items["Mundus_Issuer"] as string ?? issuer;
                }
            };
        }


        public static IApplicationBuilder UseMundusAuthentication(this IApplicationBuilder app)
        {
            app.UseCors("MundusSatelliteCorsPolicy");
            app.UseAuthentication();
            app.UseAuthorization();

            return app;
        }
    }
}
