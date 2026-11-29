package api

import (
 "encoding/json"
 "fmt"
 "net/http"
 "reflect"
 "strconv"
 "strings"

 "github.com/danielgtaylor/huma/v2"
 "github.com/danielgtaylor/huma/v2/adapters/humafiber"
 "github.com/gofiber/fiber/v3"
 "gamescale/control/auth"
)

func registerOperation(api huma.API, op huma.Operation, handler fiber.Handler) {
 callback := func(ctx huma.Context) { c := humafiber.Unwrap(ctx); if err := handler(c); err != nil { _ = c.App().ErrorHandler(c, err) } }
 api.Adapter().Handle(&op, callback)
 api.OpenAPI().AddOperation(&op)
 if op.Method == http.MethodGet { head := op; head.Method = http.MethodHead; api.Adapter().Handle(&head, callback) }
}

type operationSpec struct {
 method, path, id, tag, summary string
 handler fiber.Handler
 request, response reflect.Type
 optional bool
 errors []int
}

func (r *Router) registerOpenAPI() {
 config := huma.DefaultConfig("Gamescale Control API", "1.0.0")
 config.OpenAPIPath, config.DocsPath, config.SchemasPath = "", "", ""
 config.CreateHooks = nil
 api := humafiber.New(r.app, config)
 api.OpenAPI().Components.SecuritySchemes = map[string]*huma.SecurityScheme{
  "userBearer": {Type:"http", Scheme:"bearer", BearerFormat:"JWT"},
  "serverBearer": {Type:"http", Scheme:"bearer", Description:"Server service token"},
  "adminSession": {Type:"apiKey", In:"cookie", Name:adminCookie},
 }
 user := auth.RequireUser(r.cfg.JWTSecret, r.store)
 admin := auth.RequireAdmin(r.cfg.JWTSecret, r.store)
 server := auth.RequireServerToken(r.store)
 specs := []operationSpec{
  {"GET","/auth/google/start","startGoogleLogin","Auth","Start Google login",r.handleGoogleStart,nil,nil,false,[]int{400}},
  {"GET","/auth/google/callback","completeGoogleLogin","Auth","Complete Google login",r.handleGoogleCallback,nil,nil,false,[]int{400,500}},
  {"POST","/auth/token","exchangeLoginCode","Auth","Exchange a login code",r.handleExchangeToken,reflect.TypeFor[tokenExchangeRequest](),reflect.TypeFor[tokenExchangeResponse](),false,[]int{400,401}},
  {"GET","/admin/auth/login","startAdminLogin","Auth","Start admin login",r.handleAdminLogin,nil,nil,false,[]int{500,503}},
  {"POST","/admin/auth/logout","endAdminSession","Auth","End admin session",r.handleAdminLogout,nil,nil,false,[]int{403,500,503}},
  {"GET","/api/v1/me","getMe","User","Get current user",user(r.handleMe),nil,reflect.TypeFor[meResponse](),false,[]int{500}},
  {"POST","/api/v1/enrollments","createEnrollment","User","Create enrollment",user(r.handleCreateEnrollment),reflect.TypeFor[createEnrollmentRequest](),reflect.TypeFor[createEnrollmentResponse](),true,[]int{400,409,500,503}},
  {"POST","/api/v1/enrollments/{id}/claim","claimEnrollment","User","Claim enrollment",user(r.handleClaimEnrollment),reflect.TypeFor[nodeIdentityRequest](),reflect.TypeFor[claimEnrollmentResponse](),false,[]int{400,403,404,500}},
  {"GET","/api/v1/enrollments/{id}","getEnrollmentStatus","User","Get enrollment status",user(r.handleGetEnrollment),nil,reflect.TypeFor[statusResponse](),false,[]int{403,404}},
  {"GET","/api/v1/servers","listServers","User","List servers",user(r.handleListServers),nil,reflect.TypeFor[serverListResponse](),false,[]int{500}},
  {"GET","/api/v1/admin/tailscale-config","getTailscaleConfig","Admin","Get Tailscale configuration",admin(r.handleGetTailscaleConfig),nil,reflect.TypeFor[tailscaleConfigResponse](),false,[]int{500}},
  {"PUT","/api/v1/admin/tailscale-config","putTailscaleConfig","Admin","Update Tailscale configuration",admin(r.handlePutTailscaleConfig),reflect.TypeFor[putTailscaleConfigRequest](),reflect.TypeFor[putTailscaleConfigResponse](),false,[]int{400,409,500}},
  {"GET","/api/v1/admin/enrollments","listPendingEnrollments","Admin","List pending enrollments",r.adminQueueAuth(r.handleListEnrollments),nil,reflect.TypeFor[enrollmentListResponse](),false,[]int{500}},
  {"POST","/api/v1/admin/enrollments/{id}/approve","approveEnrollment","Admin","Approve enrollment",admin(r.handleApproveEnrollment),nil,reflect.TypeFor[statusResponse](),false,[]int{404,500}},
  {"POST","/api/v1/admin/enrollments/{id}/reject","rejectEnrollment","Admin","Reject enrollment",admin(r.handleRejectEnrollment),reflect.TypeFor[rejectEnrollmentRequest](),reflect.TypeFor[statusResponse](),true,[]int{404,500}},
  {"POST","/api/v1/admin/devices/{id}/revoke","revokeDevice","Admin","Revoke device",admin(r.handleRevokeDevice),nil,reflect.TypeFor[statusResponse](),false,[]int{500}},
  {"POST","/api/v1/admin/users/{id}/block","blockUser","Admin","Block user",admin(r.handleBlockUser),nil,reflect.TypeFor[statusResponse](),false,[]int{500}},
  {"POST","/api/v1/admin/servers","createServer","Admin","Create server",admin(r.handleCreateServer),reflect.TypeFor[createServerRequest](),reflect.TypeFor[createServerResponse](),false,[]int{400,500,503}},
  {"POST","/api/v1/internal/servers/{id}/register","registerServer","Internal","Register server",server(r.handleRegisterServer),reflect.TypeFor[nodeIdentityRequest](),reflect.TypeFor[statusResponse](),false,[]int{400,403,500}},
  {"GET","/api/v1/internal/devices/by-stable-id/{stableId}","lookupDevice","Internal","Look up device",server(r.handleLookupDevice),nil,reflect.TypeFor[lookupDeviceResponse](),false,[]int{404,500}},
 }
 schema := func(t reflect.Type) *huma.Schema { return api.OpenAPI().Components.Schemas.Schema(t, true, "") }
 jsonMedia := func(t reflect.Type) map[string]*huma.MediaType { return map[string]*huma.MediaType{"application/json":{Schema:schema(t)}} }
 for _, s := range specs {
  op := huma.Operation{Method:s.method,Path:s.path,OperationID:s.id,Tags:[]string{s.tag},Summary:s.summary,Responses:map[string]*huma.Response{}}
  if s.tag != "Auth" { credential := "userBearer"; if s.tag == "Internal" { credential = "serverBearer" }; op.Security = []map[string][]string{{credential:{}}}; if s.tag == "Admin" { op.Description = "Requires the current stored admin role." } }
  if s.id == "listPendingEnrollments" { op.Security = []map[string][]string{{"userBearer":{}},{"adminSession":{}}} }
  if strings.Contains(s.path,"{id}") { op.Parameters = append(op.Parameters, &huma.Param{Name:"id", In:"path", Required:true, Schema:&huma.Schema{Type:"string"}}) }
  if strings.Contains(s.path,"{stableId}") { op.Parameters = append(op.Parameters, &huma.Param{Name:"stableId", In:"path", Required:true, Schema:&huma.Schema{Type:"string"}}) }
  if s.id == "startGoogleLogin" { op.Parameters = append(op.Parameters, &huma.Param{Name:"redirect_uri", In:"query", Required:true, Schema:&huma.Schema{Type:"string"}}, &huma.Param{Name:"state", In:"query", Schema:&huma.Schema{Type:"string"}}) }
  if s.id == "completeGoogleLogin" { op.Parameters = append(op.Parameters, &huma.Param{Name:"state", In:"query", Required:true, Schema:&huma.Schema{Type:"string"}}, &huma.Param{Name:"code", In:"query", Required:true, Description:"Required for a successful provider grant", Schema:&huma.Schema{Type:"string"}}) }
  if s.id == "endAdminSession" { op.Parameters = append(op.Parameters, &huma.Param{Name:"Origin", In:"header", Required:true, Schema:&huma.Schema{Type:"string"}}, &huma.Param{Name:adminCookie, In:"cookie", Schema:&huma.Schema{Type:"string"}}) }
  if s.request != nil { op.RequestBody = &huma.RequestBody{Required:!s.optional, Content:jsonMedia(s.request)} }
  if s.response != nil { op.Responses["200"] = &huma.Response{Description:"Success", Content:jsonMedia(s.response)} } else { op.Responses["302"] = &huma.Response{Description:"Redirect", Headers:map[string]*huma.Param{"Location":{Schema:&huma.Schema{Type:"string"}}}} }
  if s.id == "endAdminSession" { delete(op.Responses,"302"); op.Responses["204"] = &huma.Response{Description:"Session ended"} }
  if s.id == "completeGoogleLogin" { op.Description = "Browser admin callbacks redirect to /admin/ or fixed login error notices and set a session cookie."; op.Responses["302"].Headers["Set-Cookie"] = &huma.Param{Schema:&huma.Schema{Type:"string"}} }
  if s.id == "startAdminLogin" { op.Responses["302"].Headers["Set-Cookie"] = &huma.Param{Schema:&huma.Schema{Type:"string"}} }
  for _, status := range s.errors { op.Responses[strconv.Itoa(status)] = &huma.Response{Description:http.StatusText(status), Content:jsonMedia(reflect.TypeFor[errorResponse]())} }
  if s.tag != "Auth" { for _, status := range []string{"401","403"} { response := op.Responses[status]; if response == nil { response = &huma.Response{Description:"Authentication or authorization failed", Content:map[string]*huma.MediaType{}}; op.Responses[status] = response }; response.Content["text/plain"] = &huma.MediaType{Schema:&huma.Schema{Type:"string", Description:"JSON text error followed by a newline"}} } }
  registerOperation(api, op, s.handler)
 }
 jsonBytes, err := json.Marshal(api.OpenAPI()); if err != nil { panic(fmt.Errorf("marshal OpenAPI: %w",err)) }
 yamlBytes, err := api.OpenAPI().YAML(); if err != nil { panic(fmt.Errorf("marshal OpenAPI YAML: %w",err)) }
 for _, doc := range []struct{path, contentType string; body []byte}{{"/openapi.json","application/openapi+json",jsonBytes},{"/openapi.yaml","application/openapi+yaml",yamlBytes}} { d := doc; r.app.Add([]string{"GET","HEAD"},d.path,func(c fiber.Ctx) error { c.Set("Content-Type",d.contentType); return c.Send(d.body) }) }
}
