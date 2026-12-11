#
# Copyright © 2020-2026 Ping Identity Corporation (obst@forgerock.com)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

FROM ${docker.ig-fapi-pep-rs-image}
# Switching back to forgerock user, app will run as this
USER forgerock

# Fail the build (on every target platform) unless the base image really contains the IG release this component targets
RUN test -f ${INSTALL_DIR}/lib/openig-core-${openig.version}.jar || \
    { echo "ERROR: base image does not contain IG ${openig.version}; found: $(ls ${INSTALL_DIR}/lib | grep '^openig-core-')" >&2; exit 1; }

# Layer OB-specific dependencies, scripts, routes and audit schemas on top of Core RS.
# secrets/ and config/ (admin.json, config.json, logback.xml) are already provided by the base image.
# Remove Core RS routes/services directory before copying OB routes to avoid stale routes.
RUN rm -rf ${IG_INSTANCE_DIR}/config/routes/services
COPY --chown=forgerock:root dependencies ${IG_INSTANCE_DIR}/extra
COPY --chown=forgerock:root configuration/scripts ${IG_INSTANCE_DIR}/scripts
COPY --chown=forgerock:root configuration/config ${IG_INSTANCE_DIR}/config
COPY --chown=forgerock:root configuration/audit-schemas ${IG_INSTANCE_DIR}/audit-schemas/

# Check that the OB extension jar exists before continuing
RUN test -f ${IG_INSTANCE_DIR}/extra/secure-api-gateway-ig-extensions-ob-[0-9.]*.jar