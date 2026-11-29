package api

import (
 "time"
 "gamescale/control/store"
)

type tokenExchangeRequest struct { Code string `json:"code" required:"false"` }
type tokenExchangeResponse struct { AccessToken string `json:"accessToken"`; User store.User `json:"user"` }
type meResponse struct { User *store.User `json:"user"`; Devices []store.ClientDevice `json:"devices"` }
type createEnrollmentRequest struct { Name string `json:"name" required:"false"` }
type createEnrollmentResponse struct { EnrollmentID string `json:"enrollmentId"`; Hostname string `json:"hostname"`; AuthKey string `json:"authKey"`; ExpiresAt time.Time `json:"expiresAt"` }
type nodeIdentityRequest struct { NodeKey string `json:"nodeKey" required:"false"`; StableID string `json:"stableId" required:"false"` }
type claimEnrollmentResponse struct { Status string `json:"status"`; DeviceID string `json:"deviceId"` }
type statusResponse struct { Status string `json:"status"` }
type serverListItem struct { Name string `json:"name"`; Hostname string `json:"hostname"`; Region string `json:"region"`; Forwards []string `json:"forwards"` }
type serverListResponse struct { Servers []serverListItem `json:"servers"` }
type tailscaleConfigResponse struct { Configured bool `json:"configured"`; Tailnet *string `json:"tailnet,omitempty"`; ClientOAuthID *string `json:"clientOauthId,omitempty"`; AdminOAuthID *string `json:"adminOauthId,omitempty"`; UpdatedAt *time.Time `json:"updatedAt,omitempty"` }
type putTailscaleConfigRequest struct { Tailnet string `json:"tailnet" required:"false"`; ClientOAuthID string `json:"clientOauthId" required:"false"`; ClientOAuthSecret string `json:"clientOauthSecret" required:"false"`; AdminOAuthID string `json:"adminOauthId" required:"false"`; AdminOAuthSecret string `json:"adminOauthSecret" required:"false"`; ConfirmReplaceTailnet bool `json:"confirmReplaceTailnet" required:"false"` }
type putTailscaleConfigResponse struct { OK bool `json:"ok"`; TailnetChanged bool `json:"tailnetChanged"` }
type enrollmentListResponse struct { Enrollments []store.Enrollment `json:"enrollments"` }
type rejectEnrollmentRequest struct { BlockUser bool `json:"blockUser" required:"false"` }
type createServerRequest struct { Name string `json:"name" required:"false"`; Region string `json:"region" required:"false"`; Forwards []string `json:"forwards" required:"false"` }
type createServerResponse struct { ServerID string `json:"serverId"`; Hostname string `json:"hostname"`; AuthKey string `json:"authKey"`; ServiceToken string `json:"serviceToken"` }
type lookupDeviceResponse struct { Allowed bool `json:"allowed"`; UserID string `json:"userId"`; Email string `json:"email"`; DisplayName string `json:"displayName"`; Role string `json:"role"`; DeviceStatus string `json:"deviceStatus"`; UserStatus string `json:"userStatus"` }
type errorResponse struct { Error string `json:"error"`; Message string `json:"message"` }
