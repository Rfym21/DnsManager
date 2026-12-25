package httpapi

import "github.com/go-chi/chi/v5"

// Modules register routes in init. The protected router is always inside the
// authenticated group, including CSRF and mutation serialization middleware.
type routeInstaller func(*API, chi.Router)

var featureRoutes, loginRoutes, publicRoutes []routeInstaller

func registerFeatureRoutes(f routeInstaller) { featureRoutes = append(featureRoutes, f) }
func registerLoginRoutes(f routeInstaller)   { loginRoutes = append(loginRoutes, f) }
func registerPublicRoutes(f routeInstaller)  { publicRoutes = append(publicRoutes, f) }
