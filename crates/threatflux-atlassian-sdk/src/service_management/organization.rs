//! Customers, and the organizations they are grouped in.

use reqwest::Method;
use serde_json::{json, Value};

use super::{
    experimental, CreateCustomer, CustomerQuery, EntityProperty, Organization, OrganizationQuery,
    PageQuery, PropertyKeys, ServiceManagement, ServicePage, ServiceUser,
};
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};

/// The query that has a duplicate customer answered with 409.
///
/// Jira answers 400 without it, which looks like a malformed request.
const STRICT_CONFLICT: [(&str, &str); 1] = [("strictConflictStatusCode", "true")];

/// The body that names `account_ids`.
pub(super) fn accounts_body(account_ids: &[&str]) -> Result<Value> {
    if account_ids.is_empty() {
        return Err(AtlassianError::validation("there is no account id to send"));
    }
    Ok(json!({ "accountIds": account_ids }))
}

/// The body that names an organization, whose id Jira takes only as a number here.
fn organization_body(organization_id: &str) -> Result<Value> {
    let id: u64 = organization_id
        .parse()
        .map_err(|_| AtlassianError::validation("an organization id is a number"))?;
    Ok(json!({ "organizationId": id }))
}

impl ServiceManagement<'_> {
    /// Creates a customer on the site, without adding them to a service desk. `POST
    /// /rest/servicedeskapi/customer`.
    ///
    /// Needs the Jira administrator permission. An email address that is already in use
    /// is a 409.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_customer(&self, customer: &CreateCustomer) -> Result<ServiceUser> {
        let query = STRICT_CONFLICT;
        let body = serde_json::to_value(customer)?;
        let segments = ["rest", "servicedeskapi", "customer"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body),
            )
            .await
    }

    /// Takes away the portal access of a customer who has no other access to the site.
    /// `PUT /rest/servicedeskapi/customer/user/{account_id}/revoke-portal-only-access`.
    ///
    /// They can no longer sign in, raise requests or read the ones they raised. Needs
    /// the site administrator permission.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn revoke_portal_access(&self, account_id: &str) -> Result<()> {
        let segments = [
            "rest",
            "servicedeskapi",
            "customer",
            "user",
            account_id,
            "revoke-portal-only-access",
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::PUT,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the customers of a service desk. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/customer`.
    ///
    /// Experimental.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_customers(
        &self,
        service_desk: &str,
        options: &CustomerQuery,
    ) -> Result<ServicePage<ServiceUser>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "customer",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe)
                    .pairs(&query)
                    .headers(experimental()),
            )
            .await
    }

    /// Adds customers to a service desk. Those already on it are left alone. `POST
    /// /rest/servicedeskapi/servicedesk/{service_desk}/customer`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no account id, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn add_customers(&self, service_desk: &str, account_ids: &[&str]) -> Result<()> {
        let body = accounts_body(account_ids)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "customer",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Removes customers from a service desk. `DELETE
    /// /rest/servicedeskapi/servicedesk/{service_desk}/customer`.
    ///
    /// Experimental. The access of the service desk has to be closed.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no account id, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn remove_customers(&self, service_desk: &str, account_ids: &[&str]) -> Result<()> {
        let body = accounts_body(account_ids)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "customer",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe)
                    .json(&body)
                    .headers(experimental()),
            )
            .await
    }

    /// Creates a customer, adds them to a service desk and emails them an invitation.
    /// `POST /rest/servicedeskapi/servicedesk/{service_desk}/customer/invite`.
    ///
    /// Experimental. An email address that is already in use is a 409. Atlassian does
    /// not document what the reply holds, so none of it is returned.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn invite_customer(
        &self,
        service_desk: &str,
        customer: &CreateCustomer,
    ) -> Result<()> {
        let query = STRICT_CONFLICT;
        let body = serde_json::to_value(customer)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "customer",
            "invite",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .pairs(&query)
                    .json(&body)
                    .headers(experimental()),
            )
            .await
    }

    /// Lists the organizations of the site. A customer sees only their own. `GET
    /// /rest/servicedeskapi/organization`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_organizations(
        &self,
        options: &OrganizationQuery,
    ) -> Result<ServicePage<Organization>> {
        let query = options.pairs();
        let segments = ["rest", "servicedeskapi", "organization"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Creates an organization, or returns the one that already has this name. `POST
    /// /rest/servicedeskapi/organization`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_organization(&self, name: &str) -> Result<Organization> {
        let body = json!({ "name": name });
        let segments = ["rest", "servicedeskapi", "organization"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads an organization. `GET
    /// /rest/servicedeskapi/organization/{organization_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_organization(&self, organization_id: &str) -> Result<Organization> {
        let segments = ["rest", "servicedeskapi", "organization", organization_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Deletes an organization, whatever it is still linked to. Its customers stay.
    /// `DELETE /rest/servicedeskapi/organization/{organization_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_organization(&self, organization_id: &str) -> Result<()> {
        let segments = ["rest", "servicedeskapi", "organization", organization_id];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the customers in an organization. `GET
    /// /rest/servicedeskapi/organization/{organization_id}/user`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_organization_users(
        &self,
        organization_id: &str,
        options: &PageQuery,
    ) -> Result<ServicePage<ServiceUser>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "organization",
            organization_id,
            "user",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Adds customers to an organization. `POST
    /// /rest/servicedeskapi/organization/{organization_id}/user`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no account id, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn add_organization_users(
        &self,
        organization_id: &str,
        account_ids: &[&str],
    ) -> Result<()> {
        let body = accounts_body(account_ids)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "organization",
            organization_id,
            "user",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Removes customers from an organization. `DELETE
    /// /rest/servicedeskapi/organization/{organization_id}/user`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if there is no account id, before anything is
    /// sent. Otherwise whatever the transport returns.
    pub async fn remove_organization_users(
        &self,
        organization_id: &str,
        account_ids: &[&str],
    ) -> Result<()> {
        let body = accounts_body(account_ids)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "organization",
            organization_id,
            "user",
        ];
        self.transport
            .apply(TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Lists the keys of the properties stored on an organization. `GET
    /// /rest/servicedeskapi/organization/{organization_id}/property`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_organization_properties(
        &self,
        organization_id: &str,
    ) -> Result<PropertyKeys> {
        let segments = [
            "rest",
            "servicedeskapi",
            "organization",
            organization_id,
            "property",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads a property of an organization. `GET
    /// /rest/servicedeskapi/organization/{organization_id}/property/{key}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_organization_property(
        &self,
        organization_id: &str,
        key: &str,
    ) -> Result<EntityProperty> {
        let segments = [
            "rest",
            "servicedeskapi",
            "organization",
            organization_id,
            "property",
            key,
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Stores a property on an organization, replacing the value it had. `PUT
    /// /rest/servicedeskapi/organization/{organization_id}/property/{key}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_organization_property(
        &self,
        organization_id: &str,
        key: &str,
        value: &Value,
    ) -> Result<()> {
        let segments = [
            "rest",
            "servicedeskapi",
            "organization",
            organization_id,
            "property",
            key,
        ];
        self.transport
            .apply(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(value))
            .await
    }

    /// Removes a property from an organization. `DELETE
    /// /rest/servicedeskapi/organization/{organization_id}/property/{key}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_organization_property(
        &self,
        organization_id: &str,
        key: &str,
    ) -> Result<()> {
        let segments = [
            "rest",
            "servicedeskapi",
            "organization",
            organization_id,
            "property",
            key,
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the organizations linked to a service desk. `GET
    /// /rest/servicedeskapi/servicedesk/{service_desk}/organization`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_service_desk_organizations(
        &self,
        service_desk: &str,
        options: &OrganizationQuery,
    ) -> Result<ServicePage<Organization>> {
        let query = options.pairs();
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "organization",
        ];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Links an organization to a service desk. `POST
    /// /rest/servicedeskapi/servicedesk/{service_desk}/organization`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the organization id is not a number, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn add_service_desk_organization(
        &self,
        service_desk: &str,
        organization_id: &str,
    ) -> Result<()> {
        let body = organization_body(organization_id)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "organization",
        ];
        self.transport
            .apply(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Unlinks an organization from a service desk. `DELETE
    /// /rest/servicedeskapi/servicedesk/{service_desk}/organization`.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the organization id is not a number, before
    /// anything is sent. Otherwise whatever the transport returns.
    pub async fn remove_service_desk_organization(
        &self,
        service_desk: &str,
        organization_id: &str,
    ) -> Result<()> {
        let body = organization_body(organization_id)?;
        let segments = [
            "rest",
            "servicedeskapi",
            "servicedesk",
            service_desk,
            "organization",
        ];
        self.transport
            .apply(TransportRequest::new(Method::DELETE, &segments, Idempotency::Safe).json(&body))
            .await
    }
}
