import { createFileRoute } from "@tanstack/react-router";
import { getSecretMetadata } from "@/server/custody.functions";
import { SecretPage } from "@/features/realm/custody/pages";
export const Route = createFileRoute("/realm/$realmId/secrets/$secretId")({
  loader: ({ params }) =>
    getSecretMetadata({ data: { realmId: params.realmId, secretId: params.secretId } }),
  component: () => <SecretPage key={Route.useParams().secretId} data={Route.useLoaderData()} />,
});
