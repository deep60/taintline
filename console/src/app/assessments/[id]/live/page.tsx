import { Suspense } from "react";
import { PageSkeleton } from "@/components/shared/States";
import { LiveAssessmentView } from "./live-assessment-view";

export default function Page({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  return (
    <Suspense fallback={<PageSkeleton />}>
      {params.then(({ id }) => (
        <LiveAssessmentView id={id} />
      ))}
    </Suspense>
  );
}
