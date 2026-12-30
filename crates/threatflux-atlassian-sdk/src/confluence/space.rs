//! Spaces, their roles and their properties.

use reqwest::Method;
use serde_json::{json, Value};

use super::model::{
    AvailableSpacePermission, ChangedSpace, ClassificationLevel, CursorPage, Label, LongTaskRef,
    PermittedOperations, RoleAssignment, Space, SpacePermission, SpaceProperty, SpaceRole,
    SpaceRoleMode, SpaceRoleTask,
};
use super::query::{
    LabelQuery, ListQuery, PropertyQuery, RoleAssignmentQuery, SpaceOptions, SpaceQuery,
    SpaceRoleQuery,
};
use super::request::{CreateSpace, RoleAssignmentInput, SpaceRoleInput, UpdateSpace, VersionInput};
use super::Confluence;
use crate::client::{Idempotency, TransportRequest};
use crate::error::{AtlassianError, Result};

/// The body of a change to a space, in the form v1 takes it.
fn space_change(change: &UpdateSpace) -> Result<Value> {
    let mut body = serde_json::to_value(change)?;
    if let Some(description) = &change.description {
        body["description"] =
            json!({ "plain": { "value": description, "representation": "plain" } });
    }
    Ok(body)
}

impl Confluence<'_> {
    /// Lists spaces. `GET /wiki/api/v2/spaces`.
    ///
    /// Every other v2 call names a space by id. To get the id of a key, list with
    /// [`keys`](SpaceQuery::keys).
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_spaces(&self, options: &SpaceQuery) -> Result<CursorPage<Space>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a space. `GET /wiki/api/v2/spaces/{space_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_space(&self, space_id: &str, options: &SpaceOptions) -> Result<Space> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id];
        self.transport
            .fetch(TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query))
            .await
    }

    /// Creates a space. `POST /wiki/api/v2/spaces`.
    ///
    /// Confluence offers this route on sites that use space roles.
    /// [`get_space_role_mode`](Self::get_space_role_mode) says whether a site does.
    ///
    /// # Errors
    ///
    /// [`AtlassianError::Validation`] if the space has neither a key nor an alias,
    /// before anything is sent. Otherwise whatever the transport returns.
    pub async fn create_space(&self, space: &CreateSpace) -> Result<Space> {
        if space.key.is_none() && space.alias.is_none() {
            return Err(AtlassianError::validation(
                "a new space needs a key or an alias",
            ));
        }
        let body = serde_json::to_value(space)?;
        let segments = ["wiki", "api", "v2", "spaces"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Changes the name, description or status of a space. `PUT
    /// /wiki/rest/api/space/{space_key}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_space(
        &self,
        space_key: &str,
        change: &UpdateSpace,
    ) -> Result<ChangedSpace> {
        let body = space_change(change)?;
        let segments = ["wiki", "rest", "api", "space", space_key];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a space and everything in it for good, without the trash. `DELETE
    /// /wiki/rest/api/space/{space_key}`.
    ///
    /// The deletion goes on after the reply. Read how far it is with
    /// [`get_long_task`](Self::get_long_task).
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_space(&self, space_key: &str) -> Result<LongTaskRef> {
        let segments = ["wiki", "rest", "api", "space", space_key];
        self.transport
            .store(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the labels of a space itself. `GET /wiki/api/v2/spaces/{space_id}/labels`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_labels(
        &self,
        space_id: &str,
        options: &LabelQuery,
    ) -> Result<CursorPage<Label>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id, "labels"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the labels in use on the content of a space. `GET
    /// /wiki/api/v2/spaces/{space_id}/content/labels`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_content_labels(
        &self,
        space_id: &str,
        options: &LabelQuery,
    ) -> Result<CursorPage<Label>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id, "content", "labels"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists what the caller may do in a space. `GET
    /// /wiki/api/v2/spaces/{space_id}/operations`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_operations(&self, space_id: &str) -> Result<PermittedOperations> {
        let segments = ["wiki", "api", "v2", "spaces", space_id, "operations"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists who may do what in a space. `GET
    /// /wiki/api/v2/spaces/{space_id}/permissions`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_permissions(
        &self,
        space_id: &str,
        options: &ListQuery,
    ) -> Result<CursorPage<SpacePermission>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id, "permissions"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the permissions that a space role can hold. `GET
    /// /wiki/api/v2/space-permissions`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_available_space_permissions(
        &self,
        options: &ListQuery,
    ) -> Result<CursorPage<AvailableSpacePermission>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "space-permissions"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Lists the properties of a space. `GET
    /// /wiki/api/v2/spaces/{space_id}/properties`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_properties(
        &self,
        space_id: &str,
        options: &PropertyQuery,
    ) -> Result<CursorPage<SpaceProperty>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id, "properties"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a property of a space. `GET
    /// /wiki/api/v2/spaces/{space_id}/properties/{property_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_space_property(
        &self,
        space_id: &str,
        property_id: &str,
    ) -> Result<SpaceProperty> {
        let segments = [
            "wiki",
            "api",
            "v2",
            "spaces",
            space_id,
            "properties",
            property_id,
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Stores a value on a space under a new key. `POST
    /// /wiki/api/v2/spaces/{space_id}/properties`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_space_property(
        &self,
        space_id: &str,
        key: &str,
        value: &Value,
    ) -> Result<SpaceProperty> {
        let body = json!({ "key": key, "value": value });
        let segments = ["wiki", "api", "v2", "spaces", space_id, "properties"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Replaces the value of a property of a space. `PUT
    /// /wiki/api/v2/spaces/{space_id}/properties/{property_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_space_property(
        &self,
        space_id: &str,
        property_id: &str,
        key: &str,
        value: &Value,
        version: &VersionInput,
    ) -> Result<SpaceProperty> {
        let body = json!({ "key": key, "value": value, "version": version });
        let segments = [
            "wiki",
            "api",
            "v2",
            "spaces",
            space_id,
            "properties",
            property_id,
        ];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a property of a space. `DELETE
    /// /wiki/api/v2/spaces/{space_id}/properties/{property_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_space_property(&self, space_id: &str, property_id: &str) -> Result<()> {
        let segments = [
            "wiki",
            "api",
            "v2",
            "spaces",
            space_id,
            "properties",
            property_id,
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Reads how far the site is in moving to space roles. `GET
    /// /wiki/api/v2/space-role-mode`.
    ///
    /// The other space role calls work only where roles are on.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_space_role_mode(&self) -> Result<SpaceRoleMode> {
        let segments = ["wiki", "api", "v2", "space-role-mode"];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists the space roles of the site. `GET /wiki/api/v2/space-roles`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_space_roles(
        &self,
        options: &SpaceRoleQuery,
    ) -> Result<CursorPage<SpaceRole>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "space-roles"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Reads a space role. `GET /wiki/api/v2/space-roles/{role_id}`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_space_role(&self, role_id: &str) -> Result<SpaceRole> {
        let segments = ["wiki", "api", "v2", "space-roles", role_id];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Creates a space role. It takes a person who administers the site, not an app.
    /// `POST /wiki/api/v2/space-roles`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn create_space_role(&self, role: &SpaceRoleInput) -> Result<SpaceRole> {
        let body = serde_json::to_value(role)?;
        let segments = ["wiki", "api", "v2", "space-roles"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Replaces a space role. It takes a person who administers the site, not an app.
    /// `PUT /wiki/api/v2/space-roles/{role_id}`.
    ///
    /// Confluence goes on applying the change after the reply.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn update_space_role(
        &self,
        role_id: &str,
        role: &SpaceRoleInput,
    ) -> Result<SpaceRoleTask> {
        let body = serde_json::to_value(role)?;
        let segments = ["wiki", "api", "v2", "space-roles", role_id];
        self.transport
            .store(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Deletes a space role. It takes a person who administers the site, not an app.
    /// `DELETE /wiki/api/v2/space-roles/{role_id}`.
    ///
    /// Confluence goes on applying the change after the reply.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn delete_space_role(&self, role_id: &str) -> Result<SpaceRoleTask> {
        let segments = ["wiki", "api", "v2", "space-roles", role_id];
        self.transport
            .store(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Lists who has which role in a space. `GET
    /// /wiki/api/v2/spaces/{space_id}/role-assignments`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn list_role_assignments(
        &self,
        space_id: &str,
        options: &RoleAssignmentQuery,
    ) -> Result<CursorPage<RoleAssignment>> {
        let query = options.pairs();
        let segments = ["wiki", "api", "v2", "spaces", space_id, "role-assignments"];
        self.transport
            .fetch_page(
                TransportRequest::new(Method::GET, &segments, Idempotency::Safe).pairs(&query),
            )
            .await
    }

    /// Gives roles in a space, or takes them away. Those it does not name stay as they
    /// are. `POST /wiki/api/v2/spaces/{space_id}/role-assignments`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_role_assignments(
        &self,
        space_id: &str,
        assignments: &[RoleAssignmentInput],
    ) -> Result<CursorPage<RoleAssignment>> {
        let body = serde_json::to_value(assignments)?;
        let segments = ["wiki", "api", "v2", "spaces", space_id, "role-assignments"];
        self.transport
            .store(
                TransportRequest::new(Method::POST, &segments, Idempotency::UnsafeWrite)
                    .json(&body),
            )
            .await
    }

    /// Reads the classification that new content in a space gets. `GET
    /// /wiki/api/v2/spaces/{space_id}/classification-level/default`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn get_space_classification(&self, space_id: &str) -> Result<ClassificationLevel> {
        let segments = [
            "wiki",
            "api",
            "v2",
            "spaces",
            space_id,
            "classification-level",
            "default",
        ];
        self.transport
            .fetch(TransportRequest::new(
                Method::GET,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }

    /// Sets the classification that new content in a space gets. `PUT
    /// /wiki/api/v2/spaces/{space_id}/classification-level/default`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn set_space_classification(&self, space_id: &str, level_id: &str) -> Result<()> {
        let body = json!({ "id": level_id });
        let segments = [
            "wiki",
            "api",
            "v2",
            "spaces",
            space_id,
            "classification-level",
            "default",
        ];
        self.transport
            .apply(TransportRequest::new(Method::PUT, &segments, Idempotency::Safe).json(&body))
            .await
    }

    /// Takes the default classification off a space. `DELETE
    /// /wiki/api/v2/spaces/{space_id}/classification-level/default`.
    ///
    /// # Errors
    ///
    /// Whatever the transport returns.
    pub async fn remove_space_classification(&self, space_id: &str) -> Result<()> {
        let segments = [
            "wiki",
            "api",
            "v2",
            "spaces",
            space_id,
            "classification-level",
            "default",
        ];
        self.transport
            .apply(TransportRequest::new(
                Method::DELETE,
                &segments,
                Idempotency::Safe,
            ))
            .await
    }
}
